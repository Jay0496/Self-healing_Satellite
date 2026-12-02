from datetime import datetime, timezone

import pytest

from flight.telemetry.sensor_probe import (
    SensorProbe,
    SensorProbeConfigurationError,
    SensorProbePolicy,
    SignalRange,
)


class SequenceReader:
    def __init__(self, samples):
        self.samples = list(samples)
        self.calls = []

    def read_sensor(self, sensor_id):
        self.calls.append(sensor_id)
        if not self.samples:
            raise RuntimeError("no test sample remaining")
        sample = self.samples.pop(0)
        if isinstance(sample, Exception):
            raise sample
        return sample


def ina_policy(required=3):
    return SensorProbePolicy(
        sensor_id="ina219",
        signal_ranges={
            "bus_voltage_v": SignalRange(7.0, 8.2, "V"),
            "current_ma": SignalRange(0.0, 500.0, "mA"),
        },
        healthy_samples_required=required,
    )


def healthy_sample(voltage=7.6):
    return {
        "values": {"bus_voltage_v": voltage, "current_ma": 120.0},
        "units": {"bus_voltage_v": "V", "current_ma": "mA"},
        "errors": [],
    }


def test_probe_emits_timestamped_record_and_requires_consecutive_healthy_reads():
    times = iter(
        [
            "2026-12-02T10:00:00Z",
            "2026-12-02T10:00:01Z",
            "2026-12-02T10:00:02Z",
        ]
    )
    reader = SequenceReader([healthy_sample(), healthy_sample(), healthy_sample()])
    probe = SensorProbe(
        reader,
        {"ina219": ina_policy()},
        clock=lambda: next(times),
    )

    first = probe.sample("scenario-a", "ina219")
    assert first.status == "HEALTHY"
    assert first.sample_sequence == 1
    assert not probe.recovery_verified("scenario-a", "ina219")

    probe.sample("scenario-a", "ina219")
    assert not probe.recovery_verified("scenario-a", "ina219")
    third = probe.sample("scenario-a", "ina219")
    assert third.observed_at == "2026-12-02T10:00:02Z"
    assert probe.recovery_verified("scenario-a", "ina219")
    assert reader.calls == ["ina219"] * 3


def test_faulted_or_error_read_resets_consecutive_health_count():
    reader = SequenceReader([
        healthy_sample(),
        healthy_sample(voltage=0.0),
        healthy_sample(),
        RuntimeError("I2C unavailable"),
    ])
    probe = SensorProbe(
        reader,
        {"ina219": ina_policy(required=2)},
        clock=lambda: datetime.now(timezone.utc).isoformat(),
    )

    probe.sample("scenario-a", "ina219")
    faulted = probe.sample("scenario-a", "ina219")
    assert faulted.status == "FAULTED"
    assert not probe.recovery_verified("scenario-a", "ina219")

    probe.sample("scenario-a", "ina219")
    error = probe.sample("scenario-a", "ina219")
    assert error.status == "READ_ERROR"
    assert "I2C unavailable" in error.errors[0]
    assert not probe.recovery_verified("scenario-a", "ina219")


def test_missing_required_measurement_is_a_read_error():
    reader = SequenceReader([{
        "values": {"bus_voltage_v": 7.6},
        "units": {"bus_voltage_v": "V"},
    }])
    probe = SensorProbe(reader, {"ina219": ina_policy()})

    reading = probe.sample("scenario-a", "ina219")
    assert reading.status == "READ_ERROR"
    assert reading.values["current_ma"] is None
    assert "missing required signal: current_ma" in reading.errors


def test_probe_policy_is_required_and_validated():
    probe = SensorProbe(SequenceReader([]), {})
    with pytest.raises(SensorProbeConfigurationError, match="no probe policy"):
        probe.sample("scenario-a", "ina219")

    with pytest.raises(SensorProbeConfigurationError, match="at least one"):
        SensorProbePolicy("ina219", {}).validate()


def test_probe_reset_clears_scenario_sequence_and_verification():
    reader = SequenceReader([healthy_sample(), healthy_sample()])
    probe = SensorProbe(reader, {"ina219": ina_policy(required=1)})

    first = probe.sample("scenario-a", "ina219")
    assert probe.recovery_verified("scenario-a", "ina219")
    probe.reset_scenario("scenario-a", "ina219")
    second = probe.sample("scenario-a", "ina219")

    assert first.sample_sequence == second.sample_sequence == 1
    assert probe.recovery_verified("scenario-a", "ina219")
