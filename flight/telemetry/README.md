# Flight Telemetry

This module is the home for onboard telemetry acquisition, validation,
normalization, and handoff to flight processing. Device-specific acquisition
stays here; shared message formats belong in `shared/protocol/`.

## Read-only Pi sensor probe

`pi_reader.py` wraps the confirmed `test.py` hardware setup:

| sensor | address | calls | probe signals |
| --- | --- | --- | --- |
| INA219 | `0x40` bus 1 | `voltage()` V, `current()` mA | `bus_voltage_v`, `current_ma` |
| MPU6050 | `0x68` | `get_accel_data()` g | `accel_x_g`, `accel_y_g`, `accel_z_g`, `accel_norm_g` |
| BMP280 | `0x77` bus 1 | `get_temperature()` C, `get_pressure()` hPa | `temperature_c`, `pressure_hpa` |

`sensor_probe.py` adds timestamped, bounded `SensorProbeReading` records and
requires consecutive healthy samples before recovery is verified. Reading the
probe never performs recovery; the INA219 `configure()` call is the library's
required one-time setup.

Check the real Pi with:

```bash
python -m flight.telemetry.pi_reader --sensor ina219 --samples 5
python -m flight.telemetry.pi_reader --sensor mpu6050 --samples 5
python -m flight.telemetry.pi_reader --sensor bmp280 --samples 5
```

**Thresholds are provisional.** `default_sensor_policies()` uses wide physical
plausibility ranges. Run the command above on a known-good Pi, record the
observed values, then confirm that each injected fault moves the affected
signal outside the range before marking that sensor/fault pair validated.
