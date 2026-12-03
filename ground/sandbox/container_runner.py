"""In-container entrypoint for one isolated generated-fix validation."""

from __future__ import annotations

import argparse
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import json
import os
import re
from pathlib import Path
from typing import Any, Mapping

SENSOR_IDS = {"ina219", "mpu6050", "bmp280"}
FAULTS = {
    "ina219": {"power_down", "adc_disabled", "calibration", "zero_calibration"},
    "mpu6050": {"sleep", "accel_disabled", "x_disabled", "y_disabled", "z_disabled"},
    "bmp280": {"sleep", "temp_disabled", "pressure_disabled"},
}
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


class MockSensorAdapter:
    """Register-level fake that exposes only one selected sensor/register."""

    def __init__(self, sensor_id: str, fixture: dict[str, Any]) -> None:
        self.sensor_id = sensor_id
        self.fixture = fixture
        self.registers = {fixture["register"]: fixture["faulted_value"]}
        self.writes: list[tuple[str, int, int]] = []
        self.sample_sequence = 0

    def _check_target(self, sensor_id: str, register: int) -> None:
        if sensor_id != self.sensor_id:
            raise PermissionError("cross-sensor access denied by sandbox adapter")
        if register != self.fixture["register"]:
            raise PermissionError("register is outside the fault fixture")

    def read_sensor(self, sensor_id: str) -> dict[str, Any]:
        if sensor_id != self.sensor_id:
            raise PermissionError("cross-sensor access denied by sandbox adapter")
        register = self.fixture["register"]
        value = self.registers[register]
        status = "HEALTHY" if value == self.fixture["original_value"] else "FAULTED"
        self.sample_sequence += 1
        return {
            "sensor_id": sensor_id,
            "status": status,
            "sample_sequence": self.sample_sequence,
            "values": {"configuration_register": value},
            "units": {"configuration_register": "register"},
        }

    def read_register(self, sensor_id: str, register: int) -> int:
        self._check_target(sensor_id, register)
        return self.registers[register]

    def write_register(self, sensor_id: str, register: int, value: int) -> None:
        self._check_target(sensor_id, register)
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError("register value must be an integer")
        maximum = 0xFFFF if sensor_id == "ina219" else 0xFF
        if not 0 <= value <= maximum:
            raise ValueError("register value is outside the sensor's width")
        self.registers[register] = value
        self.writes.append((sensor_id, register, value))


def _arguments():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sensor-id", required=True, choices=sorted(SENSOR_IDS))
    parser.add_argument("--physical-fault-id", required=True)
    return parser.parse_args()


def _load_module(path: Path):
    spec = importlib.util.spec_from_file_location("candidate_recovery", path)
    if spec is None or spec.loader is None:
        raise ValueError("candidate recovery entrypoint cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    recover = getattr(module, "recover", None)
    if not callable(recover):
        raise TypeError("candidate must define recover(context, sensor_adapter)")
    return recover


def _load_noop():
    path = Path("/opt/sandbox/no_op_stub.py")
    spec = importlib.util.spec_from_file_location("trusted_no_op_stub", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("trusted NO_OP_STUB fixture is missing")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.run_no_op_stub


def run(sensor_id: str, fault_id: str) -> dict[str, Any]:
    if sensor_id not in SENSOR_IDS or fault_id not in FAULTS[sensor_id]:
        raise ValueError("unsupported sandbox sensor/fault selection")
    profile = json.loads(Path("/opt/sandbox/sensor_profile.json").read_bytes())
    if (
        not isinstance(profile, dict)
        or profile.get("sensor_id") != sensor_id
        or fault_id not in profile.get("supported_faults", [])
        or not {"read_sensor", "read_register", "write_register"}
        <= set(profile.get("adapter_methods", []))
    ):
        raise ValueError("sandbox profile does not match the selected sensor/fault")
    candidate_root = Path("/candidate")
    fixture_path = Path("/opt/sandbox/fixtures") / f"{fault_id}.json"
    recovery_path = candidate_root / "recovery" / sensor_id / "recover.py"
    rules_path = candidate_root / "fsm_rules.json"
    source = recovery_path.read_bytes()
    rules_bytes = rules_path.read_bytes()
    source_hash = hashlib.sha256(source).hexdigest()
    rules_hash = hashlib.sha256(rules_bytes).hexdigest()
    report: dict[str, Any] = {
        "status": "FAIL",
        "sandbox_profile": sensor_id,
        "image_digest": "",
        "recovery_sha256": source_hash,
        "fsm_rules_sha256": rules_hash,
        "passed": 0,
        "failed": 0,
        "skipped": 0,
    }

    try:
        if len(source) > 256_000 or len(rules_bytes) > 1_000_000:
            raise ValueError("candidate files exceed sandbox size limits")
        rules = json.loads(rules_bytes)
        if not isinstance(rules, dict) or not isinstance(rules.get("rules"), list):
            raise ValueError("FSM rules document is invalid")
        target_rules = [
            item for item in rules["rules"]
            if isinstance(item, dict)
            and item.get("sensor_id") == sensor_id
            and item.get("physical_fault_id") == fault_id
        ]
        if len(target_rules) != 1:
            raise ValueError("candidate rules lack one exact sensor/fault target")
        target_rule = target_rules[0]
        if (
            target_rule.get("recovery_entrypoint")
            != f"recovery/{sensor_id}/recover.py"
            or not ID_RE.fullmatch(str(target_rule.get("bundle_id", "")))
        ):
            raise ValueError("candidate target rule uses an invalid fixed entrypoint")
        report["passed"] += 1

        noop = _load_noop()
        adapter = MockSensorAdapter(sensor_id, json.loads(fixture_path.read_bytes()))
        noop_result = noop(reason="sandbox false positive", scenario_id="sandbox-scenario")
        if noop_result.get("sensor_writes") != 0 or adapter.writes:
            raise AssertionError("trusted NO_OP_STUB must make zero sensor writes")
        report["passed"] += 1

        recover = _load_module(recovery_path)
        context = {
            "scenario_id": "sandbox-scenario",
            "sensor_id": sensor_id,
            "physical_fault_id": fault_id,
            "attempt": 1,
            "pre_fault_snapshot": {
                "register": adapter.fixture["register"],
                "original_value": adapter.fixture["original_value"],
            },
            "latest_probe": adapter.read_sensor(sensor_id),
        }
        result = recover(context, adapter)
        if not isinstance(result, Mapping) or result.get("status") != "COMPLETED":
            raise AssertionError("recover() must return status=COMPLETED")
        report["passed"] += 1
        if adapter.read_sensor(sensor_id)["status"] != "HEALTHY":
            raise AssertionError("recovery did not restore the mock postcondition")
        if adapter.writes != [(
            sensor_id,
            adapter.fixture["register"],
            adapter.fixture["original_value"],
        )]:
            raise AssertionError("recovery must restore only the target register once")
        verification = [adapter.read_sensor(sensor_id) for _ in range(3)]
        if (
            len({sample["sample_sequence"] for sample in verification}) != 3
            or any(sample["status"] != "HEALTHY" for sample in verification)
        ):
            raise AssertionError("three distinct healthy mock probe samples are required")
        report["passed"] += 1
        report["status"] = "PASS"
    except BaseException as exc:
        report["failed"] = 1
        report["error_type"] = type(exc).__name__
    return report


def main() -> int:
    args = _arguments()
    with open(os.devnull, "w", encoding="utf-8") as sink:
        with redirect_stdout(sink), redirect_stderr(sink):
            report = run(args.sensor_id, args.physical_fault_id)
    print(
        "SANDBOX_REPORT=" + json.dumps(
            report,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ),
        flush=True,
    )
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
