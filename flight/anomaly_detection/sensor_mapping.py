"""Explicit mapping from model/simulator signal labels to physical sensor IDs.

Only mappings backed by the current lab sensor suite are included. A signal
without an entry is intentionally unattributed and must not select hardware
recovery code by guesswork.
"""

from __future__ import annotations

MODEL_SIGNAL_TO_SENSOR = {
    # The INA219 is the lab device used for the EPS voltage/current channel.
    "Battery_Voltage": "ina219",
    # These are representative temperature channels mapped to the lab BMP280.
    "Battery_Temp": "bmp280",
    "NanoCom_Temp": "bmp280",
    # Coarse spin axes are the available lab IMU equivalent.
    "X_Coarse_Spin": "mpu6050",
    "Y_Coarse_Spin": "mpu6050",
    "Z_Coarse_Spin": "mpu6050",
}

SENSOR_SHAPED_SIGNAL_TO_SENSOR = {
    "temperature_c": "bmp280",
    "pressure_hpa": "bmp280",
    "bus_voltage_v": "ina219",
    "current_ma": "ina219",
    "power_mw": "ina219",
    "gyro_x_dps": "mpu6050",
    "gyro_y_dps": "mpu6050",
    "gyro_z_dps": "mpu6050",
    "accel_x_g": "mpu6050",
    "accel_y_g": "mpu6050",
    "accel_z_g": "mpu6050",
    "roll_deg": "mpu6050",
    "pitch_deg": "mpu6050",
    "yaw_deg": "mpu6050",
}


def physical_sensor_for_signal(signal: str) -> str | None:
    """Return a configured lab sensor ID, or None when no physical mapping exists."""
    return MODEL_SIGNAL_TO_SENSOR.get(signal) or SENSOR_SHAPED_SIGNAL_TO_SENSOR.get(signal)
