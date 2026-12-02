import pytest

from flight.anomaly_detection.sensor_mapping import physical_sensor_for_signal


@pytest.mark.parametrize(
    ("signal", "expected"),
    [
        ("Battery_Voltage", "ina219"),
        ("Battery_Temp", "bmp280"),
        ("NanoCom_Temp", "bmp280"),
        ("X_Coarse_Spin", "mpu6050"),
        ("temperature_c", "bmp280"),
        ("bus_voltage_v", "ina219"),
        ("gyro_z_dps", "mpu6050"),
    ],
)
def test_known_signal_maps_to_physical_lab_sensor(signal, expected):
    assert physical_sensor_for_signal(signal) == expected


@pytest.mark.parametrize(
    "signal",
    ["PD1_CSS_theta", "Background_RSSI", "unknown_signal"],
)
def test_unmapped_signal_does_not_guess_physical_sensor(signal):
    assert physical_sensor_for_signal(signal) is None
