import json

from flight.fsm.incidents import build_incident_event, persist_fsm_incident
from flight.storage.buffer import TelemetryBuffer
from shared.protocol import (
    FaultDetectionEvent,
    FaultInjectionResult,
    IncidentPackage,
    SensorProbeReading,
    TelemetryRecord,
)


def fsm_details(
    *,
    event_type="NO_SOLUTION",
    generation=1,
    attempt_count=0,
    bundle_id=None,
):
    detection = FaultDetectionEvent(
        event_id="detector-1",
        run_id="run-1",
        event_type="ANOMALY_DETECTED",
        observed_at="2026-12-02T10:00:01Z",
        signal="Battery_Voltage",
        sensor_id="ina219",
        subsystem="EPS_POWER",
        anomaly_score=9.0,
        threshold=2.0,
        channel_residual=4.0,
        evidence_sample_ids=("sample-1",),
        scenario_id="scenario-1",
    )
    injection = FaultInjectionResult(
        command_id="command-1",
        scenario_id="scenario-1",
        sensor_id="ina219",
        physical_fault_id="power_down",
        status="INJECTED",
        occurred_at="2026-12-02T10:00:02Z",
        register=0,
        original_value=32767,
        modified_value=32760,
    )
    probe = SensorProbeReading(
        scenario_id="scenario-1",
        sensor_id="ina219",
        observed_at="2026-12-02T10:00:03Z",
        status="FAULTED",
        values={"bus_voltage_v": 0.0},
        units={"bus_voltage_v": "V"},
        sample_sequence=1,
    )
    return {
        "incident_id": "incident-1",
        "scenario_id": "scenario-1",
        "event_type": event_type,
        "reason": "NO_INSTALLED_FIX",
        "state": "WAITING_FOR_GROUND_FIX",
        "sensor_id": "ina219",
        "signal": "Battery_Voltage",
        "physical_fault_id": "power_down",
        "attempt_count": attempt_count,
        "fsm_version": "fsm-1",
        "bundle_id": bundle_id,
        "detector_event": detection.to_dict(),
        "injection_result": injection.to_dict(),
        "latest_probe": probe.to_dict(),
        "ground_generation": generation,
    }


def telemetry_sample():
    return TelemetryRecord(
        run_id="run-1",
        sample_id="sample-1",
        sequence=1,
        sensor_id="ina219",
        signal="Battery_Voltage",
        value=0.0,
        unit="mV",
        measurement_time="2026-12-02T10:00:00Z",
        publish_time="2026-12-02T10:00:00Z",
        source="simulator",
        transform_id="fault_voltage_stuck_v1",
        provenance="fault_injected",
    )


def test_fsm_evidence_becomes_valid_idempotent_ground_event():
    event = build_incident_event(
        fsm_details(),
        telemetry_records=[telemetry_sample()],
        created_at="2026-12-02T10:00:04Z",
    )
    package = IncidentPackage.from_dict(json.loads(event["message"]))

    assert event["state"] == "NO_SOLUTION"
    assert len(event["event_uid"]) == 64
    assert package.incident_id == "incident-1"
    assert package.sensor_id == "ina219"
    assert package.signal == "Battery_Voltage"
    assert package.simulated_fault == "voltage_stuck"
    assert package.pre_fault_snapshot == {
        "command_id": "command-1",
        "occurred_at": "2026-12-02T10:00:02Z",
        "status": "INJECTED",
        "sensor_id": "ina219",
        "physical_fault_id": "power_down",
        "register": 0,
        "original_value": 32767,
        "modified_value": 32760,
        "source": "authenticated_fault_injection_result",
    }
    assert package.probe_readings[0].status == "FAULTED"
    assert "ground_generation:1" in package.evidence_refs
    assert f"flight_event:{event['event_uid']}" in package.evidence_refs


def test_same_incident_retry_has_a_distinct_generation_event_uid():
    first = build_incident_event(fsm_details(), created_at="2026-12-02T10:00:04Z")
    retry = build_incident_event(
        fsm_details(
            event_type="NO_SOLUTION_AFTER_APPROVED_FIX",
            generation=2,
            attempt_count=1,
            bundle_id="bundle-1",
        ),
        created_at="2026-12-02T10:01:04Z",
    )

    assert first["event_uid"] != retry["event_uid"]
    assert json.loads(retry["message"])["event_type"] == "NO_SOLUTION_AFTER_APPROVED_FIX"


def test_incident_builder_marks_missing_model_attribution_without_guessing():
    details = fsm_details()
    details["detector_event"] = None
    details["signal"] = None
    event = build_incident_event(details, created_at="2026-12-02T10:00:04Z")
    package = IncidentPackage.from_dict(json.loads(event["message"]))

    assert package.signal == "unattributed"
    assert package.simulated_fault == "unattributed"


def test_incident_preserves_detector_injector_sensor_disagreement():
    details = fsm_details()
    details["detector_event"]["sensor_id"] = "mpu6050"
    details["reason"] = "DETECTOR_INJECTOR_SENSOR_MISMATCH"
    event = build_incident_event(details, created_at="2026-12-02T10:00:04Z")
    package = IncidentPackage.from_dict(json.loads(event["message"]))

    assert package.sensor_id == "ina219"
    assert package.injection_result.sensor_id == "ina219"
    assert package.detector_event.sensor_id == "mpu6050"


def test_fsm_incident_is_durably_queued_and_audited_once(tmp_path):
    class Audit:
        def __init__(self):
            self.entries = []

        def append(self, event_type, details):
            self.entries.append((event_type, details))

    buffer = TelemetryBuffer(tmp_path / "flight.sqlite3")
    audit = Audit()
    buffer.store(telemetry_sample())

    assert persist_fsm_incident(
        buffer,
        audit,
        fsm_details(),
    )
    assert not persist_fsm_incident(buffer, audit, fsm_details())
    pending = buffer.pending_events()
    assert len(pending) == 1
    package = IncidentPackage.from_dict(json.loads(pending[0]["message"]))
    assert package.telemetry_window[0]["sample_id"] == "sample-1"
    assert len(audit.entries) == 1
    assert audit.entries[0][0] == "NO_SOLUTION"
    buffer.close()


def test_ground_incidents_are_prioritized_and_event_batches_are_size_bounded(tmp_path):
    buffer = TelemetryBuffer(tmp_path / "flight.sqlite3")
    buffer.event("ONLINE", "ground link available")
    buffer.event("BLACKOUT", "ground link unavailable")
    buffer.event("NO_SOLUTION", '{"incident_id":"incident-1"}', event_uid="incident-1")

    priority = buffer.pending_events()
    assert priority[0]["state"] == "NO_SOLUTION"

    bounded = buffer.pending_events(limit=100, max_payload_bytes=220)
    encoded_size = len(json.dumps(bounded, separators=(",", ":")).encode())
    assert encoded_size <= 220
    assert bounded[0]["state"] == "NO_SOLUTION"
    buffer.close()
