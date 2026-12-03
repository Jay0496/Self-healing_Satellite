from flight.telemetry.pi_reader import (
    PiSensorReader,
    build_pi_sensor_probe,
    default_sensor_policies,
)


class Handle:
    def __init__(self, values):
        self.values = values

    def read(self):
        return dict(self.values)


class Broken:
    def read(self):
        raise OSError("I2C bus unavailable")


def reader(values_by_sensor):
    return PiSensorReader(
        factories={
            sensor_id: (lambda _bus, values=values: Handle(values))
            for sensor_id, values in values_by_sensor.items()
        }
    )


def test_default_policies_cover_all_three_canonical_sensors():
    policies = default_sensor_policies()
    assert set(policies) == {"ina219", "mpu6050", "bmp280"}
    for policy in policies.values():
        policy.validate()


def test_ina_and_bmp_readings_normalize_and_classify_as_healthy():
    probe = build_pi_sensor_probe(
        reader({
            "ina219": {"bus_voltage_v": 7.42, "current_ma": 118.5},
            "bmp280": {"temperature_c": 21.4, "pressure_hpa": 1013.2},
            "mpu6050": {
                "accel_x_g": 0.01,
                "accel_y_g": -0.02,
                "accel_z_g": 0.99,
                "accel_norm_g": 0.9902,
            },
        })
    )

    ina = probe.sample("scenario", "ina219")
    bmp = probe.sample("scenario", "bmp280")
    mpu = probe.sample("scenario", "mpu6050")

    assert ina.status == "HEALTHY"
    assert ina.values == {"bus_voltage_v": 7.42, "current_ma": 118.5}
    assert ina.units == {"bus_voltage_v": "V", "current_ma": "mA"}
    assert bmp.status == "HEALTHY"
    assert mpu.status == "HEALTHY"


def test_faulted_register_reading_leaves_the_healthy_interval():
    probe = build_pi_sensor_probe(
        reader({"ina219": {"bus_voltage_v": 0.0, "current_ma": 0.0}})
    )
    reading = probe.sample("scenario", "ina219")
    assert reading.status == "FAULTED"


def test_reader_initialization_failure_becomes_a_bounded_read_error():
    probe = build_pi_sensor_probe(
        PiSensorReader(factories={"ina219": lambda _bus: Broken()})
    )
    reading = probe.sample("scenario", "ina219")
    assert reading.status == "READ_ERROR"
    assert "I2C bus unavailable" in reading.errors[0]
