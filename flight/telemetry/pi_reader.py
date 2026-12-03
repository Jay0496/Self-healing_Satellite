"""Read-only Pi sensor reader matching the team's ``test.py`` hardware setup.

The reader mirrors the confirmed I2C addresses and library calls:

* BMP280 at ``0x77`` on bus 1 (``get_temperature`` / ``get_pressure``)
* INA219 at ``0x40`` on bus 1 (``voltage`` in V / ``current`` in mA)
* MPU6050 at ``0x68`` (``get_accel_data`` returns g on each axis)

Only reads are performed after construction; ``INA219.configure()`` is the
library's required one-time setup call. The module never imports hardware
libraries at import time, so it is safe to import on a developer machine.

The default healthy ranges are provisional. Verify them against a known-good
Pi before marking any physical fault coverage as validated.
"""

from __future__ import annotations

import argparse
import json
import math
import threading
from typing import Any, Callable, Mapping

from flight.telemetry.sensor_probe import (
    SensorProbe,
    SensorProbePolicy,
    SignalRange,
)

BMP280_ADDRESS = 0x77
INA219_ADDRESS = 0x40
MPU6050_ADDRESS = 0x68
DEFAULT_I2C_BUS = 1

SENSOR_UNITS: Mapping[str, Mapping[str, str]] = {
    "bmp280": {"temperature_c": "C", "pressure_hpa": "hPa"},
    "ina219": {"bus_voltage_v": "V", "current_ma": "mA"},
    "mpu6050": {
        "accel_x_g": "g",
        "accel_y_g": "g",
        "accel_z_g": "g",
        "accel_norm_g": "g",
    },
}


def _finite(value: object, signal: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"{signal} is not finite")
    return number


class _Bmp280Handle:
    def __init__(self, device: Any) -> None:
        self.device = device

    def read(self) -> Mapping[str, float]:
        return {
            "temperature_c": _finite(self.device.get_temperature(), "temperature_c"),
            "pressure_hpa": _finite(self.device.get_pressure(), "pressure_hpa"),
        }


class _Ina219Handle:
    def __init__(self, device: Any) -> None:
        self.device = device

    def read(self) -> Mapping[str, float]:
        return {
            "bus_voltage_v": _finite(self.device.voltage(), "bus_voltage_v"),
            "current_ma": _finite(self.device.current(), "current_ma"),
        }


class _Mpu6050Handle:
    def __init__(self, device: Any) -> None:
        self.device = device

    def read(self) -> Mapping[str, float]:
        # The library defaults to m/s^2; the probe contract and policy use g.
        accel = self.device.get_accel_data(g=True)
        if not isinstance(accel, Mapping):
            raise TypeError("get_accel_data must return a mapping")
        x = _finite(accel["x"], "accel_x_g")
        y = _finite(accel["y"], "accel_y_g")
        z = _finite(accel["z"], "accel_z_g")
        return {
            "accel_x_g": x,
            "accel_y_g": y,
            "accel_z_g": z,
            "accel_norm_g": math.sqrt(x * x + y * y + z * z),
        }


def _open_bmp280(bus: Any) -> Any:
    from bmp280 import BMP280

    return _Bmp280Handle(BMP280(i2c_dev=bus, i2c_addr=BMP280_ADDRESS))


def _open_ina219(_bus: Any) -> Any:
    from ina219 import INA219

    device = INA219(0.1, address=INA219_ADDRESS, busnum=DEFAULT_I2C_BUS)
    device.configure()
    return _Ina219Handle(device)


def _open_mpu6050(_bus: Any) -> Any:
    from mpu6050 import mpu6050

    return _Mpu6050Handle(mpu6050(MPU6050_ADDRESS))


_DEFAULT_FACTORIES: Mapping[str, Callable[[Any], Any]] = {
    "bmp280": _open_bmp280,
    "ina219": _open_ina219,
    "mpu6050": _open_mpu6050,
}


class PiSensorReader:
    """Implement ``SensorReader`` with the confirmed Pi hardware calls.

    ``factories`` may be replaced in tests with callables that return an object
    exposing ``read() -> mapping``. One SMBus handle is created lazily and shared
    by the BMP280 factory; the other libraries manage their own bus handles.
    """

    def __init__(
        self,
        *,
        bus_number: int = DEFAULT_I2C_BUS,
        factories: Mapping[str, Callable[[Any], Any]] | None = None,
    ) -> None:
        if (
            isinstance(bus_number, bool)
            or not isinstance(bus_number, int)
            or bus_number < 0
        ):
            raise ValueError("bus_number must be a non-negative integer")
        self.bus_number = bus_number
        self._factories = {**_DEFAULT_FACTORIES, **dict(factories or {})}
        if any(not callable(factory) for factory in self._factories.values()):
            raise ValueError("sensor factories must be callable")
        self._bus: Any | None = None
        self._handles: dict[str, Any] = {}
        self._init_errors: dict[str, str] = {}
        self._lock = threading.Lock()

    def _bus_handle(self) -> Any:
        if self._bus is None:
            from smbus2 import SMBus

            self._bus = SMBus(self.bus_number)
        return self._bus

    def _handle(self, sensor_id: str) -> Any:
        cached_error = self._init_errors.pop(sensor_id, None)
        handle = self._handles.get(sensor_id)
        if handle is not None:
            return handle
        try:
            try:
                bus = self._bus_handle()
            except Exception:
                # Custom/offline factories do not need SMBus; let them run and
                # report their own initialization result.
                bus = None
            handle = self._factories[sensor_id](bus)
        except Exception as exc:
            self._init_errors[sensor_id] = (
                f"{sensor_id} initialization failed: {type(exc).__name__}: {exc}"[:500]
            )
            raise
        if not callable(getattr(handle, "read", None)):
            raise TypeError(f"{sensor_id} factory must return an object with read()")
        self._handles[sensor_id] = handle
        return handle

    def read_sensor(self, sensor_id: str) -> Mapping[str, object]:
        """Return one read-only sample in the shared probe mapping shape."""
        if sensor_id not in SENSOR_UNITS:
            raise ValueError(f"unsupported sensor_id: {sensor_id}")
        with self._lock:
            try:
                values = dict(self._handle(sensor_id).read())
            except Exception as exc:
                return {
                    "values": {},
                    "units": {},
                    "errors": [
                        self._init_errors.get(
                            sensor_id,
                            f"{sensor_id} read failed: {type(exc).__name__}: {exc}"[:500],
                        )
                    ],
                }
        units = {
            signal: SENSOR_UNITS[sensor_id][signal]
            for signal in values
            if signal in SENSOR_UNITS[sensor_id]
        }
        return {"values": values, "units": units, "errors": []}


def default_sensor_policies() -> dict[str, SensorProbePolicy]:
    """Return provisional post-recovery health ranges for the three sensors.

    These are deliberately wide physical-plausibility limits, not calibrated
    spacecraft thresholds. A controlled injected configuration fault must make
    the affected signal leave the interval; confirm that on the real Pi before
    treating a sensor/fault pair as validated.
    """
    return {
        "bmp280": SensorProbePolicy(
            sensor_id="bmp280",
            signal_ranges={
                "temperature_c": SignalRange(-40.0, 85.0, "C"),
                "pressure_hpa": SignalRange(300.0, 1100.0, "hPa"),
            },
        ),
        "ina219": SensorProbePolicy(
            sensor_id="ina219",
            signal_ranges={
                "bus_voltage_v": SignalRange(1.0, 26.0, "V"),
                "current_ma": SignalRange(-3200.0, 3200.0, "mA"),
            },
        ),
        "mpu6050": SensorProbePolicy(
            sensor_id="mpu6050",
            signal_ranges={
                "accel_norm_g": SignalRange(0.5, 2.0, "g"),
            },
        ),
    }


def build_pi_sensor_probe(
    reader: PiSensorReader | None = None,
) -> SensorProbe:
    """Build the read-only probe used by the edge FSM on the Pi."""
    return SensorProbe(reader or PiSensorReader(), default_sensor_policies())


def _arguments(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Read the confirmed Pi sensors once or repeatedly (read-only)"
    )
    parser.add_argument(
        "--sensor",
        choices=sorted(SENSOR_UNITS),
        default="ina219",
    )
    parser.add_argument("--samples", type=int, default=1)
    parser.add_argument("--scenario-id", default="probe-cli")
    parser.add_argument("--bus", type=int, default=DEFAULT_I2C_BUS)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _arguments(argv)
    if args.samples < 1 or args.samples > 100:
        print("--samples must be in [1, 100]")
        return 2
    probe = build_pi_sensor_probe(PiSensorReader(bus_number=args.bus))
    healthy = 0
    for _ in range(args.samples):
        reading = probe.sample(args.scenario_id, args.sensor)
        if reading.status == "HEALTHY":
            healthy += 1
        print(
            json.dumps(
                reading.to_dict(),
                allow_nan=False,
                separators=(",", ":"),
                sort_keys=True,
            ),
            flush=True,
        )
    return 0 if healthy else 1


if __name__ == "__main__":
    raise SystemExit(main())
