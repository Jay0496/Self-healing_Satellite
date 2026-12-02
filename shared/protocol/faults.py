"""Versioned contracts for fault scenarios, sensor probes, and recovery bundles."""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import PurePosixPath
from typing import Any

from .telemetry import PROTOCOL_VERSION, TelemetryRecord

FAULT_PROTOCOL_VERSION = 1
SENSOR_IDS = frozenset({"ina219", "mpu6050", "bmp280"})
PROBE_STATES = frozenset({"HEALTHY", "FAULTED", "READ_ERROR", "UNKNOWN"})
INCIDENT_EVENTS = frozenset({"NO_SOLUTION", "NO_SOLUTION_AFTER_APPROVED_FIX"})
MAX_WINDOW_RECORDS = 256
MAX_PROBE_VALUES = 32
MAX_EVIDENCE_REFS = 128
MAX_BUNDLE_BYTES = 200_000_000
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


class FaultContractError(ValueError):
    """Raised when a fault/probe/bundle payload violates its shared contract."""


def _text(name: str, value: object, *, limit: int = 128) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise FaultContractError(f"{name} must be a non-empty string <= {limit} chars")
    return value.strip()


def _safe_id(name: str, value: object) -> str:
    result = _text(name, value)
    if not _SAFE_ID_RE.fullmatch(result):
        raise FaultContractError(f"{name} contains unsupported characters")
    return result


def _timestamp(name: str, value: object) -> str:
    result = _text(name, value, limit=64)
    try:
        parsed = datetime.fromisoformat(result.replace("Z", "+00:00"))
    except ValueError as exc:
        raise FaultContractError(f"{name} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise FaultContractError(f"{name} must include a timezone")
    return result


def _finite_number(name: str, value: object, *, optional: bool = False) -> float | None:
    if optional and value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FaultContractError(f"{name} must be numeric")
    result = float(value)
    if not math.isfinite(result):
        raise FaultContractError(f"{name} must be finite")
    return result


def _json_object(name: str, value: object, *, max_bytes: int = 32_000) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise FaultContractError(f"{name} must be an object")
    try:
        encoded = json.dumps(value, allow_nan=False, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise FaultContractError(f"{name} must contain JSON-safe values") from exc
    if len(encoded.encode("utf-8")) > max_bytes:
        raise FaultContractError(f"{name} exceeds {max_bytes} bytes")
    return value


def _require_keys(name: str, payload: object, expected: set[str]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise FaultContractError(f"{name} must be an object")
    actual = set(payload)
    missing = expected - actual
    extra = actual - expected
    if missing or extra:
        raise FaultContractError(
            f"{name} fields mismatch (missing={sorted(missing)}, extra={sorted(extra)})"
        )
    return payload


@dataclass(frozen=True, slots=True)
class FaultScenario:
    """A paired simulator fault and physical Pi fault for one test scenario."""

    scenario_id: str
    run_id: str
    simulated_signal: str
    simulated_fault: str
    sensor_id: str
    physical_fault_id: str
    triggered_at: str
    latched: bool = True
    schema_version: int = FAULT_PROTOCOL_VERSION

    def validate(self) -> None:
        _safe_id("scenario_id", self.scenario_id)
        _safe_id("run_id", self.run_id)
        _text("simulated_signal", self.simulated_signal)
        _text("simulated_fault", self.simulated_fault)
        if self.sensor_id not in SENSOR_IDS:
            raise FaultContractError(f"unsupported sensor_id: {self.sensor_id}")
        _safe_id("physical_fault_id", self.physical_fault_id)
        _timestamp("triggered_at", self.triggered_at)
        if type(self.latched) is not bool:
            raise FaultContractError("latched must be a boolean")
        if self.schema_version != FAULT_PROTOCOL_VERSION:
            raise FaultContractError(f"unsupported fault scenario version: {self.schema_version}")

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        return {
            "scenario_id": self.scenario_id,
            "run_id": self.run_id,
            "simulated_signal": self.simulated_signal,
            "simulated_fault": self.simulated_fault,
            "sensor_id": self.sensor_id,
            "physical_fault_id": self.physical_fault_id,
            "triggered_at": self.triggered_at,
            "latched": self.latched,
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, payload: object) -> "FaultScenario":
        data = _require_keys(
            "FaultScenario",
            payload,
            {
                "scenario_id", "run_id", "simulated_signal", "simulated_fault",
                "sensor_id", "physical_fault_id", "triggered_at", "latched",
                "schema_version",
            },
        )
        scenario = cls(**data)
        scenario.validate()
        return scenario


@dataclass(frozen=True, slots=True)
class SensorProbeReading:
    """One timestamped, read-only observation from a physical or mock sensor."""

    scenario_id: str
    sensor_id: str
    observed_at: str
    status: str
    values: dict[str, float | int | None]
    units: dict[str, str]
    errors: tuple[str, ...] = ()
    sample_sequence: int = 0
    schema_version: int = FAULT_PROTOCOL_VERSION

    def validate(self) -> None:
        _safe_id("scenario_id", self.scenario_id)
        if self.sensor_id not in SENSOR_IDS:
            raise FaultContractError(f"unsupported sensor_id: {self.sensor_id}")
        _timestamp("observed_at", self.observed_at)
        if self.status not in PROBE_STATES:
            raise FaultContractError(f"unsupported probe status: {self.status}")
        if not isinstance(self.values, dict) or not 1 <= len(self.values) <= MAX_PROBE_VALUES:
            raise FaultContractError(f"values must contain 1..{MAX_PROBE_VALUES} signals")
        for signal, value in self.values.items():
            _text("probe signal", signal)
            _finite_number(f"probe value {signal}", value, optional=True)
        if not isinstance(self.units, dict):
            raise FaultContractError("units must be an object")
        if set(self.units) - set(self.values):
            raise FaultContractError("units may only name signals in values")
        for signal, unit in self.units.items():
            _text(f"unit for {signal}", unit, limit=32)
        if not isinstance(self.errors, tuple) or len(self.errors) > 16:
            raise FaultContractError("errors must be a tuple of at most 16 messages")
        for error in self.errors:
            _text("probe error", error, limit=500)
        if self.status == "READ_ERROR" and not self.errors:
            raise FaultContractError("READ_ERROR requires at least one error")
        if isinstance(self.sample_sequence, bool) or not isinstance(self.sample_sequence, int):
            raise FaultContractError("sample_sequence must be an integer")
        if self.sample_sequence < 0:
            raise FaultContractError("sample_sequence must be non-negative")
        if self.schema_version != FAULT_PROTOCOL_VERSION:
            raise FaultContractError(f"unsupported probe version: {self.schema_version}")

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        return {
            "scenario_id": self.scenario_id,
            "sensor_id": self.sensor_id,
            "observed_at": self.observed_at,
            "status": self.status,
            "values": self.values,
            "units": self.units,
            "errors": list(self.errors),
            "sample_sequence": self.sample_sequence,
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, payload: object) -> "SensorProbeReading":
        data = _require_keys(
            "SensorProbeReading",
            payload,
            {
                "scenario_id", "sensor_id", "observed_at", "status", "values",
                "units", "errors", "sample_sequence", "schema_version",
            },
        )
        if isinstance(data["errors"], list):
            data["errors"] = tuple(data["errors"])
        reading = cls(**data)
        reading.validate()
        return reading


@dataclass(frozen=True, slots=True)
class IncidentPackage:
    """Bounded evidence package sent to ground after the FSM logs NO_SOLUTION."""

    incident_id: str
    scenario_id: str
    event_type: str
    reason: str
    created_at: str
    sensor_id: str
    signal: str
    simulated_fault: str
    physical_fault_id: str
    fsm_version: str
    attempt_count: int
    anomaly_score: float | None = None
    threshold: float | None = None
    active_bundle_id: str | None = None
    telemetry_window: tuple[dict[str, Any], ...] = ()
    probe_readings: tuple[SensorProbeReading, ...] = ()
    pre_fault_snapshot: dict[str, Any] | None = None
    evidence_refs: tuple[str, ...] = ()
    schema_version: int = FAULT_PROTOCOL_VERSION

    def validate(self) -> None:
        _safe_id("incident_id", self.incident_id)
        _safe_id("scenario_id", self.scenario_id)
        if self.event_type not in INCIDENT_EVENTS:
            raise FaultContractError(f"unsupported incident event: {self.event_type}")
        _text("reason", self.reason, limit=128)
        _timestamp("created_at", self.created_at)
        if self.sensor_id not in SENSOR_IDS:
            raise FaultContractError(f"unsupported sensor_id: {self.sensor_id}")
        _text("signal", self.signal)
        _text("simulated_fault", self.simulated_fault)
        _safe_id("physical_fault_id", self.physical_fault_id)
        _safe_id("fsm_version", self.fsm_version)
        if isinstance(self.attempt_count, bool) or not isinstance(self.attempt_count, int):
            raise FaultContractError("attempt_count must be an integer")
        if not 0 <= self.attempt_count <= 3:
            raise FaultContractError("attempt_count must be between 0 and 3")
        _finite_number("anomaly_score", self.anomaly_score, optional=True)
        _finite_number("threshold", self.threshold, optional=True)
        if self.active_bundle_id is not None:
            _safe_id("active_bundle_id", self.active_bundle_id)
        if not isinstance(self.telemetry_window, tuple) or len(self.telemetry_window) > MAX_WINDOW_RECORDS:
            raise FaultContractError(
                f"telemetry_window must contain at most {MAX_WINDOW_RECORDS} records"
            )
        for record in self.telemetry_window:
            TelemetryRecord.from_dict(record)
        if not isinstance(self.probe_readings, tuple) or len(self.probe_readings) > 32:
            raise FaultContractError("probe_readings must be a tuple of at most 32 readings")
        for reading in self.probe_readings:
            reading.validate()
            if reading.scenario_id != self.scenario_id or reading.sensor_id != self.sensor_id:
                raise FaultContractError("probe readings must match incident scenario and sensor")
        if self.pre_fault_snapshot is not None:
            _json_object("pre_fault_snapshot", self.pre_fault_snapshot)
        if not isinstance(self.evidence_refs, tuple) or len(self.evidence_refs) > MAX_EVIDENCE_REFS:
            raise FaultContractError(f"evidence_refs must contain at most {MAX_EVIDENCE_REFS} entries")
        for reference in self.evidence_refs:
            _text("evidence reference", reference, limit=250)
        if self.schema_version != FAULT_PROTOCOL_VERSION:
            raise FaultContractError(f"unsupported incident version: {self.schema_version}")

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        return {
            "incident_id": self.incident_id,
            "scenario_id": self.scenario_id,
            "event_type": self.event_type,
            "reason": self.reason,
            "created_at": self.created_at,
            "sensor_id": self.sensor_id,
            "signal": self.signal,
            "simulated_fault": self.simulated_fault,
            "physical_fault_id": self.physical_fault_id,
            "fsm_version": self.fsm_version,
            "attempt_count": self.attempt_count,
            "anomaly_score": self.anomaly_score,
            "threshold": self.threshold,
            "active_bundle_id": self.active_bundle_id,
            "telemetry_window": list(self.telemetry_window),
            "probe_readings": [reading.to_dict() for reading in self.probe_readings],
            "pre_fault_snapshot": self.pre_fault_snapshot,
            "evidence_refs": list(self.evidence_refs),
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, payload: object) -> "IncidentPackage":
        data = _require_keys(
            "IncidentPackage",
            payload,
            {
                "incident_id", "scenario_id", "event_type", "reason", "created_at",
                "sensor_id", "signal", "simulated_fault", "physical_fault_id",
                "fsm_version", "attempt_count", "anomaly_score", "threshold",
                "active_bundle_id", "telemetry_window", "probe_readings",
                "pre_fault_snapshot", "evidence_refs", "schema_version",
            },
        )
        if isinstance(data["probe_readings"], list):
            data["probe_readings"] = tuple(
                SensorProbeReading.from_dict(item) for item in data["probe_readings"]
            )
        if isinstance(data["telemetry_window"], list):
            data["telemetry_window"] = tuple(data["telemetry_window"])
        if isinstance(data["evidence_refs"], list):
            data["evidence_refs"] = tuple(data["evidence_refs"])
        incident = cls(**data)
        incident.validate()
        return incident


@dataclass(frozen=True, slots=True)
class RecoveryBundleManifest:
    """Metadata bound by the ground signature for one code/FSM candidate bundle."""

    bundle_id: str
    incident_id: str
    scenario_id: str
    sensor_id: str
    physical_fault_id: str
    base_fsm_version: str
    fsm_version: str
    recovery_version: str
    package_sha256: str
    package_size: int
    test_report_sha256: str
    sandbox_profile: str
    recovery_entrypoint: str
    created_at: str
    approved_by: str
    approved_at: str
    schema_version: int = FAULT_PROTOCOL_VERSION

    def validate(self) -> None:
        for name in (
            "bundle_id", "incident_id", "scenario_id", "base_fsm_version",
            "fsm_version", "recovery_version",
        ):
            _safe_id(name, getattr(self, name))
        if self.sensor_id not in SENSOR_IDS or self.sandbox_profile != self.sensor_id:
            raise FaultContractError("sensor_id and sandbox_profile must be a supported match")
        _safe_id("physical_fault_id", self.physical_fault_id)
        for name in ("package_sha256", "test_report_sha256"):
            value = _text(name, getattr(self, name), limit=64)
            if not _SHA256_RE.fullmatch(value):
                raise FaultContractError(f"{name} must be a lowercase SHA-256 digest")
        if isinstance(self.package_size, bool) or not isinstance(self.package_size, int):
            raise FaultContractError("package_size must be an integer")
        if not 1 <= self.package_size <= MAX_BUNDLE_BYTES:
            raise FaultContractError(f"package_size must be in [1, {MAX_BUNDLE_BYTES}]")
        entrypoint = _text("recovery_entrypoint", self.recovery_entrypoint, limit=200)
        path = PurePosixPath(entrypoint)
        expected = PurePosixPath("recovery") / self.sensor_id / "recover.py"
        if path.is_absolute() or ".." in path.parts or path != expected:
            raise FaultContractError("recovery_entrypoint is outside the fixed sensor bundle path")
        _timestamp("created_at", self.created_at)
        _text("approved_by", self.approved_by, limit=128)
        _timestamp("approved_at", self.approved_at)
        if self.schema_version != FAULT_PROTOCOL_VERSION:
            raise FaultContractError(f"unsupported bundle manifest version: {self.schema_version}")

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        return {
            "bundle_id": self.bundle_id,
            "incident_id": self.incident_id,
            "scenario_id": self.scenario_id,
            "sensor_id": self.sensor_id,
            "physical_fault_id": self.physical_fault_id,
            "base_fsm_version": self.base_fsm_version,
            "fsm_version": self.fsm_version,
            "recovery_version": self.recovery_version,
            "package_sha256": self.package_sha256,
            "package_size": self.package_size,
            "test_report_sha256": self.test_report_sha256,
            "sandbox_profile": self.sandbox_profile,
            "recovery_entrypoint": self.recovery_entrypoint,
            "created_at": self.created_at,
            "approved_by": self.approved_by,
            "approved_at": self.approved_at,
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, payload: object) -> "RecoveryBundleManifest":
        data = _require_keys(
            "RecoveryBundleManifest",
            payload,
            {
                "bundle_id", "incident_id", "scenario_id", "sensor_id",
                "physical_fault_id", "base_fsm_version", "fsm_version",
                "recovery_version", "package_sha256", "package_size",
                "test_report_sha256", "sandbox_profile", "recovery_entrypoint",
                "created_at", "approved_by", "approved_at", "schema_version",
            },
        )
        manifest = cls(**data)
        manifest.validate()
        return manifest
