"""Validated, declarative rules for the edge FSM.

Generated policy may select a fixed recovery entrypoint for a known
sensor/fault pair. The trusted FSM engine and NO_OP_STUB are not configurable
through this file.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

SUPPORTED_SENSORS = frozenset({"ina219", "mpu6050", "bmp280"})
TRUSTED_MAX_RECOVERY_ATTEMPTS = 3
SUPPORTED_PHYSICAL_FAULTS = {
    "ina219": frozenset({
        "power_down", "adc_disabled", "calibration", "zero_calibration",
    }),
    "mpu6050": frozenset({
        "sleep", "accel_disabled", "x_disabled", "y_disabled", "z_disabled",
    }),
    "bmp280": frozenset({"sleep", "temp_disabled", "pressure_disabled"}),
}
_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


class FSMPolicyError(ValueError):
    """Raised when an FSM ruleset is malformed or unsafe."""


def _identifier(name: str, value: object) -> str:
    if not isinstance(value, str) or not _IDENTIFIER_RE.fullmatch(value):
        raise FSMPolicyError(f"{name} must be a safe identifier")
    return value


@dataclass(frozen=True, slots=True)
class RecoveryRule:
    """One approved generated recovery module for one physical fault class."""

    sensor_id: str
    physical_fault_id: str
    bundle_id: str
    recovery_entrypoint: str
    max_attempts: int = 3
    verify_samples: int = 3
    execution_timeout_seconds: float = 2.0
    verification_timeout_seconds: float = 5.0

    def validate(self) -> None:
        if not isinstance(self.sensor_id, str) or self.sensor_id not in SUPPORTED_SENSORS:
            raise FSMPolicyError(f"unsupported sensor_id: {self.sensor_id}")
        _identifier("physical_fault_id", self.physical_fault_id)
        if self.physical_fault_id not in SUPPORTED_PHYSICAL_FAULTS[self.sensor_id]:
            raise FSMPolicyError(
                f"unsupported physical fault {self.physical_fault_id} for {self.sensor_id}"
            )
        _identifier("bundle_id", self.bundle_id)
        if not isinstance(self.recovery_entrypoint, str):
            raise FSMPolicyError("recovery_entrypoint must be a string")
        expected = PurePosixPath("recovery") / self.sensor_id / "recover.py"
        entrypoint = PurePosixPath(self.recovery_entrypoint)
        if entrypoint.is_absolute() or ".." in entrypoint.parts or entrypoint != expected:
            raise FSMPolicyError("recovery_entrypoint must use the fixed sensor bundle path")
        if isinstance(self.max_attempts, bool) or not isinstance(self.max_attempts, int):
            raise FSMPolicyError("max_attempts must be an integer")
        if not 1 <= self.max_attempts <= TRUSTED_MAX_RECOVERY_ATTEMPTS:
            raise FSMPolicyError("max_attempts must be in [1, 3]")
        if isinstance(self.verify_samples, bool) or not isinstance(self.verify_samples, int):
            raise FSMPolicyError("verify_samples must be an integer")
        if not 1 <= self.verify_samples <= 20:
            raise FSMPolicyError("verify_samples must be in [1, 20]")
        self._validate_timeout("execution_timeout_seconds", self.execution_timeout_seconds, 2.0)
        self._validate_timeout("verification_timeout_seconds", self.verification_timeout_seconds, 30.0)

    @staticmethod
    def _validate_timeout(name: str, value: object, maximum: float) -> None:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise FSMPolicyError(f"{name} must be numeric")
        try:
            numeric_value = float(value)
        except (OverflowError, ValueError) as exc:
            raise FSMPolicyError(f"{name} must be finite") from exc
        if not math.isfinite(numeric_value) or not 0.05 <= numeric_value <= maximum:
            raise FSMPolicyError(f"{name} must be between 0.05 and {maximum:g} seconds")

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        return {
            "sensor_id": self.sensor_id,
            "physical_fault_id": self.physical_fault_id,
            "bundle_id": self.bundle_id,
            "recovery_entrypoint": self.recovery_entrypoint,
            "max_attempts": self.max_attempts,
            "verify_samples": self.verify_samples,
            "execution_timeout_seconds": float(self.execution_timeout_seconds),
            "verification_timeout_seconds": float(self.verification_timeout_seconds),
        }

    @classmethod
    def from_dict(cls, payload: object) -> "RecoveryRule":
        expected = {
            "sensor_id", "physical_fault_id", "bundle_id", "recovery_entrypoint",
            "max_attempts", "verify_samples", "execution_timeout_seconds",
            "verification_timeout_seconds",
        }
        if not isinstance(payload, dict) or set(payload) != expected:
            raise FSMPolicyError("recovery rule fields do not match schema")
        rule = cls(**payload)
        rule.validate()
        return rule


@dataclass(frozen=True, slots=True)
class FSMPolicy:
    """An immutable active policy; the built-in no-op is outside this schema."""

    version: str
    rules: tuple[RecoveryRule, ...] = ()
    max_ground_generations: int = 2
    schema_version: int = 1

    def validate(self) -> None:
        _identifier("version", self.version)
        if (
            isinstance(self.schema_version, bool)
            or not isinstance(self.schema_version, int)
            or self.schema_version != 1
        ):
            raise FSMPolicyError(f"unsupported FSM policy schema: {self.schema_version}")
        if isinstance(self.max_ground_generations, bool) or not isinstance(
            self.max_ground_generations, int
        ):
            raise FSMPolicyError("max_ground_generations must be an integer")
        if not 0 <= self.max_ground_generations <= 3:
            raise FSMPolicyError("max_ground_generations must be in [0, 3]")
        if not isinstance(self.rules, tuple) or len(self.rules) > 128:
            raise FSMPolicyError("rules must be a tuple containing at most 128 entries")
        seen: set[tuple[str, str]] = set()
        for rule in self.rules:
            if not isinstance(rule, RecoveryRule):
                raise FSMPolicyError("rules must contain RecoveryRule entries")
            rule.validate()
            key = (rule.sensor_id, rule.physical_fault_id)
            if key in seen:
                raise FSMPolicyError(f"duplicate recovery rule: {key}")
            seen.add(key)

    def find_rule(self, sensor_id: str, physical_fault_id: str) -> RecoveryRule | None:
        self.validate()
        return next(
            (
                rule for rule in self.rules
                if rule.sensor_id == sensor_id
                and rule.physical_fault_id == physical_fault_id
            ),
            None,
        )

    def with_rule(self, rule: RecoveryRule, *, version: str) -> "FSMPolicy":
        rule.validate()
        current_rule = next(
            (
                item for item in self.rules
                if (item.sensor_id, item.physical_fault_id)
                == (rule.sensor_id, rule.physical_fault_id)
            ),
            None,
        )
        trusted_attempt_limit = (
            current_rule.max_attempts
            if current_rule is not None
            else TRUSTED_MAX_RECOVERY_ATTEMPTS
        )
        if rule.max_attempts != trusted_attempt_limit:
            raise FSMPolicyError("generated rule cannot change the trusted retry limit")
        retained = tuple(
            item for item in self.rules
            if (item.sensor_id, item.physical_fault_id)
            != (rule.sensor_id, rule.physical_fault_id)
        )
        updated = FSMPolicy(
            version=version,
            rules=retained + (rule,),
            max_ground_generations=self.max_ground_generations,
            schema_version=self.schema_version,
        )
        updated.validate()
        return updated

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        return {
            "schema_version": self.schema_version,
            "version": self.version,
            "max_ground_generations": self.max_ground_generations,
            "rules": [rule.to_dict() for rule in self.rules],
        }

    @classmethod
    def from_dict(cls, payload: object) -> "FSMPolicy":
        expected = {
            "schema_version", "version", "max_ground_generations", "rules"
        }
        if not isinstance(payload, dict) or set(payload) != expected:
            raise FSMPolicyError("FSM policy fields do not match schema")
        rules = payload["rules"]
        if not isinstance(rules, list) or len(rules) > 128:
            raise FSMPolicyError("rules must be a list containing at most 128 entries")
        policy = cls(
            schema_version=payload["schema_version"],
            version=payload["version"],
            max_ground_generations=payload["max_ground_generations"],
            rules=tuple(RecoveryRule.from_dict(item) for item in rules),
        )
        policy.validate()
        return policy

    @classmethod
    def from_json(cls, payload: str | bytes) -> "FSMPolicy":
        try:
            data = json.loads(payload)
        except (json.JSONDecodeError, UnicodeDecodeError, TypeError) as exc:
            raise FSMPolicyError("FSM policy is not valid JSON") from exc
        return cls.from_dict(data)

    def to_json(self) -> str:
        return json.dumps(
            self.to_dict(),
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        )
