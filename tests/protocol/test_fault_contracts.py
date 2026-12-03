from __future__ import annotations

import pytest

from shared.protocol import (
    FaultDetectionEvent,
    FaultInjectionResult,
    FaultContractError,
    FaultScenario,
    IncidentPackage,
    RecoveryBundleManifest,
    SensorProbeReading,
    TelemetryRecord,
    scenario_id_for_fault,
)


STAMP = "2026-12-02T12:00:00Z"


def sample_scenario(**updates):
    fields = {
        "scenario_id": "scenario-1",
        "run_id": "run-1",
        "simulated_signal": "Battery_Voltage",
        "simulated_fault": "stuck",
        "sensor_id": "ina219",
        "physical_fault_id": "power_down",
        "triggered_at": STAMP,
        "latched": True,
        "schema_version": 1,
    }
    return FaultScenario(**(fields | updates))


def sample_probe(**updates):
    fields = {
        "scenario_id": "scenario-1",
        "sensor_id": "ina219",
        "observed_at": STAMP,
        "status": "FAULTED",
        "values": {"bus_voltage_v": 0.0, "current_ma": 0.0},
        "units": {"bus_voltage_v": "V", "current_ma": "mA"},
        "errors": (),
        "sample_sequence": 1,
        "schema_version": 1,
    }
    return SensorProbeReading(**(fields | updates))


def sample_record():
    return TelemetryRecord(
        run_id="run-1",
        sample_id="run-1:0",
        sequence=0,
        sensor_id="eps",
        signal="Battery_Voltage",
        value=4200.0,
        unit="mV",
        measurement_time=STAMP,
        publish_time=STAMP,
        source="simulator",
        transform_id="test",
        provenance="fault_injected",
    )


def sample_incident(**updates):
    fields = {
        "incident_id": "incident-1",
        "scenario_id": "scenario-1",
        "event_type": "NO_SOLUTION",
        "reason": "NO_INSTALLED_FIX",
        "created_at": STAMP,
        "sensor_id": "ina219",
        "signal": "Battery_Voltage",
        "simulated_fault": "stuck",
        "physical_fault_id": "power_down",
        "fsm_version": "fsm-1",
        "attempt_count": 0,
        "anomaly_score": 30.0,
        "threshold": 13.9,
        "active_bundle_id": None,
        "telemetry_window": (sample_record().to_dict(),),
        "probe_readings": (sample_probe(),),
        "pre_fault_snapshot": {"register_0x00": 0x219F},
        "evidence_refs": ("flight-audit:pi01-abc#4",),
        "schema_version": 1,
    }
    return IncidentPackage(**(fields | updates))


def sample_manifest(**updates):
    fields = {
        "bundle_id": "bundle-1",
        "incident_id": "incident-1",
        "scenario_id": "scenario-1",
        "sensor_id": "ina219",
        "physical_fault_id": "power_down",
        "base_fsm_version": "fsm-1",
        "fsm_version": "fsm-2",
        "recovery_version": "recovery-ina219-1",
        "package_sha256": "a" * 64,
        "package_size": 1024,
        "test_report_sha256": "b" * 64,
        "sandbox_profile": "ina219",
        "recovery_entrypoint": "recovery/ina219/recover.py",
        "created_at": STAMP,
        "approved_by": "operator",
        "approved_at": STAMP,
        "schema_version": 1,
    }
    return RecoveryBundleManifest(**(fields | updates))


def sample_injection_result(**updates):
    fields = {
        "command_id": "command-1",
        "sensor_id": "ina219",
        "physical_fault_id": "power_down",
        "status": "INJECTED",
        "occurred_at": STAMP,
        "scenario_id": "scenario-1",
        "register": 0x00,
        "original_value": 0x219F,
        "modified_value": 0x2198,
        "reason": None,
        "schema_version": 1,
    }
    return FaultInjectionResult(**(fields | updates))


def sample_detection_event(**updates):
    fields = {
        "event_id": "event-1",
        "run_id": "run-1",
        "event_type": "ANOMALY_DETECTED",
        "observed_at": STAMP,
        "signal": "Battery_Voltage",
        "sensor_id": "ina219",
        "subsystem": "EPS_POWER",
        "anomaly_score": 30.0,
        "threshold": 13.9,
        "channel_residual": 28.0,
        "evidence_sample_ids": ("run-1:0:10",),
        "scenario_id": "scn-0123456789abcdef0123456789abcdef",
        "schema_version": 1,
    }
    return FaultDetectionEvent(**(fields | updates))


def test_fault_scenario_round_trip():
    scenario = sample_scenario()
    assert FaultScenario.from_dict(scenario.to_dict()) == scenario


def test_scenario_id_is_stable_and_bound_to_run_signal_and_fault():
    first = scenario_id_for_fault("run-1", "Battery_Voltage", "stuck")
    assert first == scenario_id_for_fault("run-1", "Battery_Voltage", "stuck")
    assert first != scenario_id_for_fault("run-2", "Battery_Voltage", "stuck")
    assert first != scenario_id_for_fault("run-1", "Battery_Temp", "stuck")
    assert first != scenario_id_for_fault("run-1", "Battery_Voltage", "drift")


def test_detection_event_round_trip_for_fsm_handoff():
    event = sample_detection_event()
    assert FaultDetectionEvent.from_json(event.to_json()) == event


def test_detection_event_can_report_unmapped_signal_without_sensor_id():
    event = sample_detection_event(sensor_id=None, signal="PD1_CSS_theta")
    assert FaultDetectionEvent.from_dict(event.to_dict()).sensor_id is None


def test_detection_event_rejects_bad_sensor_and_nonfinite_score():
    with pytest.raises(FaultContractError, match="unsupported sensor_id"):
        sample_detection_event(sensor_id="unknown").validate()
    with pytest.raises(FaultContractError, match="must be finite"):
        sample_detection_event(anomaly_score=float("nan")).validate()


@pytest.mark.parametrize(
    "updates, message",
    [
        ({"sensor_id": "unknown"}, "unsupported sensor_id"),
        ({"triggered_at": "2026-12-02T12:00:00"}, "include a timezone"),
        ({"latched": 1}, "latched must be a boolean"),
        ({"scenario_id": "../run"}, "unsupported characters"),
    ],
)
def test_fault_scenario_rejects_invalid_values(updates, message):
    with pytest.raises(FaultContractError, match=message):
        sample_scenario(**updates).validate()


def test_probe_round_trip_and_read_error_contract():
    reading = sample_probe(status="READ_ERROR", errors=("I2C timeout",))
    assert SensorProbeReading.from_dict(reading.to_dict()) == reading


def test_probe_rejects_nan_and_unexplained_read_error():
    with pytest.raises(FaultContractError, match="must be finite"):
        sample_probe(values={"bus_voltage_v": float("nan")}).validate()
    with pytest.raises(FaultContractError, match="requires at least one error"):
        sample_probe(status="READ_ERROR", errors=()).validate()


def test_fault_injection_result_round_trip():
    result = sample_injection_result()
    assert FaultInjectionResult.from_json(result.to_json()) == result


def test_fault_injection_result_rejects_incomplete_or_invalid_mapping():
    with pytest.raises(FaultContractError, match="requires register"):
        sample_injection_result(register=None).validate()
    with pytest.raises(FaultContractError, match="unsupported sensor_id"):
        sample_injection_result(sensor_id="unknown").validate()


def test_incident_round_trip_includes_telemetry_and_probe():
    incident = sample_incident()
    restored = IncidentPackage.from_dict(incident.to_dict())
    assert restored == incident
    assert restored.telemetry_window[0]["signal"] == "Battery_Voltage"
    assert restored.probe_readings[0].values["bus_voltage_v"] == 0.0


def test_legacy_incident_v1_without_optional_full_source_records_is_readable():
    payload = sample_incident().to_dict()
    payload.pop("detector_event")
    payload.pop("injection_result")

    restored = IncidentPackage.from_dict(payload)

    assert restored.detector_event is None
    assert restored.injection_result is None


def test_incident_rejects_probe_from_another_sensor_or_scenario():
    with pytest.raises(FaultContractError, match="must match incident"):
        sample_incident(
            probe_readings=(sample_probe(sensor_id="bmp280"),)
        ).validate()
    with pytest.raises(FaultContractError, match="must match incident"):
        sample_incident(
            probe_readings=(sample_probe(scenario_id="scenario-other"),)
        ).validate()


def test_incident_rejects_unbounded_window_and_attempts():
    with pytest.raises(FaultContractError, match="attempt_count"):
        sample_incident(attempt_count=4).validate()
    with pytest.raises(FaultContractError, match="at most"):
        sample_incident(
            telemetry_window=tuple(
                sample_record().to_dict() for _ in range(257)
            )
        ).validate()


def test_bundle_manifest_round_trip_and_fixed_entrypoint():
    manifest = sample_manifest()
    assert RecoveryBundleManifest.from_dict(manifest.to_dict()) == manifest


@pytest.mark.parametrize(
    "updates, message",
    [
        ({"recovery_entrypoint": "../../other.py"}, "fixed sensor bundle path"),
        ({"sensor_id": "mpu6050"}, "sandbox_profile"),
        ({"package_sha256": "NOT-A-HASH"}, "SHA-256"),
        ({"package_size": 0}, "package_size"),
        ({"approved_at": "2026-12-02T12:00:00"}, "include a timezone"),
    ],
)
def test_bundle_manifest_rejects_invalid_values(updates, message):
    with pytest.raises(FaultContractError, match=message):
        sample_manifest(**updates).validate()
