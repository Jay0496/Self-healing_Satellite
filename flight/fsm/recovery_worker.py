"""Isolated subprocess entrypoint for one verified, installed recovery module.

This file is launched by :mod:`flight.fsm.recovery_runner` with ``python -I``.
It receives the already-verified fixed source path; it never chooses a path
from model output or command-line data supplied by the model.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any, Mapping

MAX_RESULT_BYTES = 16_000
_REGISTER_WIDTH = {"ina219": 0xFFFF, "mpu6050": 0xFF, "bmp280": 0xFF}

# ``python -I`` drops the script directory from ``sys.path``; the fixed worker
# lives under flight/fsm, so make the repository importable for the hardware
# adapter without accepting a caller-provided path.
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))


class AdapterError(RuntimeError):
    pass


class MockSensorAdapter:
    """Deterministic acceptance-only register adapter."""

    def __init__(self, sensor_id: str, registers: Mapping[str, int]) -> None:
        self.sensor_id = sensor_id
        self.registers = {int(key): int(value) for key, value in registers.items()}
        self.writes: list[tuple[str, int, int]] = []

    def _check(self, sensor_id: str, register: int) -> None:
        if sensor_id != self.sensor_id:
            raise AdapterError("cross-sensor access denied")
        if isinstance(register, bool) or not isinstance(register, int):
            raise AdapterError("register must be an integer")
        if register not in self.registers:
            raise AdapterError("register is outside the acceptance mock state")

    def read_sensor(self, sensor_id: str) -> dict[str, Any]:
        if sensor_id != self.sensor_id:
            raise AdapterError("cross-sensor access denied")
        return {
            "sensor_id": sensor_id,
            "status": "FAULTED",
            "values": {
                f"register_{register}": value
                for register, value in sorted(self.registers.items())
            },
            "units": {
                f"register_{register}": "register"
                for register in self.registers
            },
        }

    def read_register(self, sensor_id: str, register: int) -> int:
        self._check(sensor_id, register)
        return self.registers[register]

    def write_register(self, sensor_id: str, register: int, value: int) -> None:
        self._check(sensor_id, register)
        if isinstance(value, bool) or not isinstance(value, int):
            raise AdapterError("register value must be an integer")
        maximum = _REGISTER_WIDTH[sensor_id]
        if not 0 <= value <= maximum:
            raise AdapterError("register value is outside the sensor width")
        self.registers[register] = value
        self.writes.append((sensor_id, register, value))

    def snapshot(self) -> dict[str, int]:
        return {str(register): value for register, value in sorted(self.registers.items())}


class HardwareSensorAdapter:
    """Real I2C adapter exposing only the three trusted operations."""

    _ADDRESSES = {"ina219": 0x40, "mpu6050": 0x68, "bmp280": 0x77}

    def __init__(self, sensor_id: str, bus_number: int = 1) -> None:
        from smbus2 import SMBus

        from flight.telemetry.pi_reader import PiSensorReader

        self.sensor_id = sensor_id
        self.bus = SMBus(bus_number)
        self.reader = PiSensorReader(bus_number=bus_number)
        self.writes: list[tuple[str, int, int]] = []

    def _check(self, sensor_id: str, register: int) -> int:
        if sensor_id != self.sensor_id:
            raise AdapterError("cross-sensor access denied")
        if isinstance(register, bool) or not isinstance(register, int):
            raise AdapterError("register must be an integer")
        if not 0 <= register <= 0xFF:
            raise AdapterError("register address is outside the I2C register map")
        return self._ADDRESSES[sensor_id]

    def read_sensor(self, sensor_id: str) -> Mapping[str, object]:
        return self.reader.read_sensor(sensor_id)

    def read_register(self, sensor_id: str, register: int) -> int:
        address = self._check(sensor_id, register)
        if sensor_id == "ina219":
            data = self.bus.read_i2c_block_data(address, register, 2)
            return (data[0] << 8) | data[1]
        maximum = _REGISTER_WIDTH[sensor_id]
        return int(self.bus.read_byte_data(address, register)) & maximum

    def write_register(self, sensor_id: str, register: int, value: int) -> None:
        address = self._check(sensor_id, register)
        if isinstance(value, bool) or not isinstance(value, int):
            raise AdapterError("register value must be an integer")
        maximum = _REGISTER_WIDTH[sensor_id]
        if not 0 <= value <= maximum:
            raise AdapterError("register value is outside the sensor width")
        if sensor_id == "ina219":
            self.bus.write_i2c_block_data(
                address, register, [(value >> 8) & 0xFF, value & 0xFF]
            )
        else:
            self.bus.write_byte_data(address, register, value)
        self.writes.append((sensor_id, register, value))

    def snapshot(self) -> dict[str, int]:
        return {}


def _arguments(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True)
    parser.add_argument("--sensor-id", required=True, choices=sorted(_REGISTER_WIDTH))
    parser.add_argument("--context", required=True)
    parser.add_argument("--adapter-mode", choices=("hardware", "mock"), required=True)
    parser.add_argument("--mock-state")
    parser.add_argument("--bus", type=int, default=1)
    return parser.parse_args(argv)


def _load_recover(path: Path):
    spec = importlib.util.spec_from_file_location("installed_recovery", path)
    if spec is None or spec.loader is None:
        raise ImportError("recovery entrypoint cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    recover = getattr(module, "recover", None)
    if not callable(recover):
        raise TypeError("recovery entrypoint must define recover(context, sensor_adapter)")
    return recover


def _result(status: str, **extra: Any) -> dict[str, Any]:
    payload = {"status": status, **extra}
    encoded = json.dumps(
        payload,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    )
    if len(encoded.encode("utf-8")) > MAX_RESULT_BYTES:
        raise ValueError("recovery result exceeds its size limit")
    return payload


def run(args: argparse.Namespace) -> dict[str, Any]:
    try:
        context = json.loads(args.context)
    except (json.JSONDecodeError, TypeError) as exc:
        raise ValueError("execution context is not valid JSON") from exc
    if not isinstance(context, dict) or len(args.context.encode("utf-8")) > 256_000:
        raise ValueError("execution context must be a bounded object")

    if args.adapter_mode == "mock":
        if not args.mock_state:
            raise ValueError("mock mode requires --mock-state")
        state = json.loads(Path(args.mock_state).read_text(encoding="utf-8"))
        adapter: Any = MockSensorAdapter(args.sensor_id, state.get("registers", {}))
    else:
        adapter = HardwareSensorAdapter(args.sensor_id, args.bus)

    recover = _load_recover(Path(args.source))
    response = recover(context, adapter)
    if not isinstance(response, Mapping) or response.get("status") != "COMPLETED":
        return _result(
            "FAILED",
            reason="RECOVERY_DID_NOT_COMPLETE",
            result_status=(
                str(response.get("status"))[:32]
                if isinstance(response, Mapping)
                else type(response).__name__
            ),
        )
    writes = [
        {"sensor_id": sensor_id, "register": register, "value": value}
        for sensor_id, register, value in getattr(adapter, "writes", [])
    ]
    return _result("COMPLETED", writes=writes, registers=adapter.snapshot())


def main(argv: list[str] | None = None) -> int:
    args = _arguments(argv)
    try:
        payload = run(args)
    except BaseException as exc:
        payload = _result("FAILED", error_type=type(exc).__name__)
    print(
        "RECOVERY_RESULT=" + json.dumps(
            payload,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ),
        flush=True,
    )
    return 0 if payload.get("status") == "COMPLETED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
