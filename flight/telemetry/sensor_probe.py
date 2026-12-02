"""Normalize read-only physical sensor reads into shared probe records.

The hardware-specific reader is injected so the probe can wrap the team's
existing sensor-reading script while unit tests use a deterministic fake.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from math import isfinite
from typing import Mapping, Protocol

from shared.protocol import SensorProbeReading


class SensorProbeConfigurationError(ValueError):
    """A sensor probe is missing a required health policy."""


class SensorReader(Protocol):
    """Read-only interface implemented by the Pi test.py adapter."""

    def read_sensor(self, sensor_id: str) -> Mapping[str, object]:
        """Return {values, units, errors}; this method must not modify hardware."""


@dataclass(frozen=True, slots=True)
class SignalRange:
    """Configured acceptable interval for one sensor signal."""

    minimum: float
    maximum: float
    unit: str

    def validate(self, signal: str) -> None:
        if not isfinite(self.minimum) or not isfinite(self.maximum):
            raise SensorProbeConfigurationError(
                f"{signal} range endpoints must be finite"
            )
        if self.minimum >= self.maximum:
            raise SensorProbeConfigurationError(
                f"{signal} minimum must be less than maximum"
            )
        if not isinstance(self.unit, str) or not self.unit.strip():
            raise SensorProbeConfigurationError(f"{signal} requires a unit")


@dataclass(frozen=True, slots=True)
class SensorProbePolicy:
    """Sensor-specific signals/ranges used for post-recovery verification."""

    sensor_id: str
    signal_ranges: Mapping[str, SignalRange]
    healthy_samples_required: int = 3

    def validate(self) -> None:
        if self.sensor_id not in {"ina219", "mpu6050", "bmp280"}:
            raise SensorProbeConfigurationError(
                f"unsupported sensor_id: {self.sensor_id}"
            )
        if not self.signal_ranges:
            raise SensorProbeConfigurationError(
                f"{self.sensor_id} needs at least one monitored signal"
            )
        if (
            isinstance(self.healthy_samples_required, bool)
            or not isinstance(self.healthy_samples_required, int)
            or self.healthy_samples_required < 1
        ):
            raise SensorProbeConfigurationError(
                "healthy_samples_required must be a positive integer"
            )
        for signal, bounds in self.signal_ranges.items():
            if not isinstance(signal, str) or not signal.strip():
                raise SensorProbeConfigurationError("signal names must be non-empty")
            bounds.validate(signal)


class SensorProbe:
    """Read and classify sensor values without performing recovery actions."""

    def __init__(
        self,
        reader: SensorReader,
        policies: Mapping[str, SensorProbePolicy],
        *,
        clock=None,
    ) -> None:
        if not callable(getattr(reader, "read_sensor", None)):
            raise TypeError("reader must implement read_sensor(sensor_id)")
        self.reader = reader
        self.policies = dict(policies)
        for sensor_id, policy in self.policies.items():
            if sensor_id != policy.sensor_id:
                raise SensorProbeConfigurationError(
                    "policy key must match policy.sensor_id"
                )
            policy.validate()
        self._clock = clock or (
            lambda: datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        )
        self._lock = threading.Lock()
        self._sequence: dict[tuple[str, str], int] = {}
        self._healthy_count: dict[tuple[str, str], int] = {}

    def sample(self, scenario_id: str, sensor_id: str) -> SensorProbeReading:
        """Take one read-only sample and update consecutive-health tracking."""
        policy = self.policies.get(sensor_id)
        if policy is None:
            raise SensorProbeConfigurationError(
                f"no probe policy configured for {sensor_id}"
            )

        key = (scenario_id, sensor_id)
        with self._lock:
            sequence = self._sequence.get(key, 0) + 1
            self._sequence[key] = sequence

        try:
            raw = self.reader.read_sensor(sensor_id)
            values, units, errors = self._normalize(raw, policy)
            status = self._classify(values, errors, policy)
        except Exception as exc:
            values, units = {}, {}
            errors = (f"sensor read failed: {type(exc).__name__}: {exc}"[:500],)
            status = "READ_ERROR"

        reading = SensorProbeReading(
            scenario_id=scenario_id,
            sensor_id=sensor_id,
            observed_at=self._clock(),
            status=status,
            values=values,
            units=units,
            errors=tuple(errors),
            sample_sequence=sequence,
        )
        reading.validate()

        with self._lock:
            if status == "HEALTHY":
                self._healthy_count[key] = self._healthy_count.get(key, 0) + 1
            else:
                self._healthy_count[key] = 0
        return reading

    def recovery_verified(self, scenario_id: str, sensor_id: str) -> bool:
        """Require N consecutive healthy reads before declaring recovery."""
        policy = self.policies.get(sensor_id)
        if policy is None:
            return False
        with self._lock:
            return (
                self._healthy_count.get((scenario_id, sensor_id), 0)
                >= policy.healthy_samples_required
            )

    def reset_scenario(self, scenario_id: str, sensor_id: str | None = None) -> None:
        """Clear verification history before starting/replaying a scenario."""
        with self._lock:
            keys = [
                key for key in self._sequence
                if key[0] == scenario_id and (sensor_id is None or key[1] == sensor_id)
            ]
            for key in keys:
                self._sequence.pop(key, None)
                self._healthy_count.pop(key, None)

    @staticmethod
    def _normalize(
        raw: Mapping[str, object],
        policy: SensorProbePolicy,
    ) -> tuple[dict[str, float | None], dict[str, str], tuple[str, ...]]:
        if not isinstance(raw, Mapping):
            raise TypeError("read_sensor must return a mapping")
        raw_values = raw.get("values", {})
        raw_units = raw.get("units", {})
        raw_errors = raw.get("errors", ())
        if not isinstance(raw_values, Mapping) or not isinstance(raw_units, Mapping):
            raise TypeError("reader values and units must be mappings")
        if not isinstance(raw_errors, (tuple, list)):
            raise TypeError("reader errors must be a list or tuple")

        values: dict[str, float | None] = {}
        units: dict[str, str] = {}
        errors = tuple(str(error)[:500] for error in raw_errors[:16])

        for signal, bounds in policy.signal_ranges.items():
            value = raw_values.get(signal)
            if value is None:
                values[signal] = None
                if not errors:
                    errors = (f"missing required signal: {signal}",)
                continue
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise TypeError(f"{signal} must be numeric")
            number = float(value)
            if not isfinite(number):
                raise ValueError(f"{signal} must be finite")
            values[signal] = number
            unit = raw_units.get(signal, bounds.unit)
            if not isinstance(unit, str) or not unit.strip():
                raise TypeError(f"{signal} unit must be a non-empty string")
            units[signal] = unit.strip()
        return values, units, errors

    @staticmethod
    def _classify(
        values: Mapping[str, float | None],
        errors: tuple[str, ...],
        policy: SensorProbePolicy,
    ) -> str:
        if errors or any(value is None for value in values.values()):
            return "READ_ERROR"
        for signal, bounds in policy.signal_ranges.items():
            value = values[signal]
            assert value is not None
            if not bounds.minimum <= value <= bounds.maximum:
                return "FAULTED"
        return "HEALTHY"
