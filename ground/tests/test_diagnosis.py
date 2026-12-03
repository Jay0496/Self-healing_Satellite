from copy import deepcopy
from datetime import datetime

import pytest

from ground.diagnosis.coverage import coverage_complete, fault_coverage_matrix
from ground.diagnosis.investigator import build_evidence_timeline, evidence_issues
from ground.diagnosis.router import route_incident
from ground.diagnosis.sensor_experts import (
    SENSOR_EXPERTS,
    UnknownSensorExpert,
    analyze_incident,
    route_sensor_expert,
)
from shared.protocol import (
    FaultDetectionEvent,
    FaultInjectionResult,
    IncidentPackage,
    SensorProbeReading,
    TelemetryRecord,
)

STAMP = "2026-12-02T10:00:04Z"


def incident(
    *,
    sensor_id="ina219",
    physical_fault_id="power_down",
    probe_status="FAULTED",
    detector_sensor_id=None,
    include_injection=True,
    include_snapshot=True,
    include_telemetry=True,
):
    scenario_id = "scenario-1"
    model_signal = {
        "ina219": "Battery_Voltage",
        "mpu6050": "X_Coarse_Spin",
        "bmp280": "Battery_Temp",
    }[sensor_id]
    detector = FaultDetectionEvent(
        event_id="detector-1",
        run_id="run-1",
        event_type="ANOMALY_DETECTED",
        observed_at="2026-12-02T10:00:01Z",
        signal=model_signal,
        sensor_id=detector_sensor_id or sensor_id,
        subsystem="EPS_POWER",
        anomaly_score=9.0,
        threshold=2.0,
        channel_residual=4.0,
        evidence_sample_ids=("sample-1",),
        scenario_id=scenario_id,
    )
    injection = FaultInjectionResult(
        command_id="command-1",
        scenario_id=scenario_id,
        sensor_id=sensor_id,
        physical_fault_id=physical_fault_id,
        status="INJECTED",
        occurred_at="2026-12-02T10:00:02Z",
        register=0,
        original_value=32767,
        modified_value=32760,
    )
    probe_values = {} if probe_status == "READ_ERROR" else {"measured": 1.0}
    probe = SensorProbeReading(
        scenario_id=scenario_id,
        sensor_id=sensor_id,
        observed_at="2026-12-02T10:00:03Z",
        status=probe_status,
        values=probe_values,
        units={} if not probe_values else {"measured": "unit"},
        errors=("I2C unavailable",) if probe_status == "READ_ERROR" else (),
        sample_sequence=1,
    )
    telemetry = TelemetryRecord(
        run_id="run-1",
        sample_id="sample-1",
        sequence=1,
        sensor_id=sensor_id,
        signal=model_signal,
        value=0.0,
        unit="mV",
        measurement_time="2026-12-02T10:00:00Z",
        publish_time="2026-12-02T10:00:00Z",
        source="simulator",
        transform_id="fault_voltage_stuck_v1",
        provenance="fault_injected",
    )
    return IncidentPackage(
        incident_id="incident-1",
        scenario_id=scenario_id,
        event_type="NO_SOLUTION",
        reason="NO_INSTALLED_FIX",
        created_at=STAMP,
        sensor_id=sensor_id,
        signal=model_signal,
        simulated_fault={
            "ina219": "voltage_stuck",
            "mpu6050": "attitude_stuck",
            "bmp280": "temperature_stuck",
        }[sensor_id],
        physical_fault_id=physical_fault_id,
        fsm_version="fsm-1",
        attempt_count=0,
        anomaly_score=9.0,
        threshold=2.0,
        telemetry_window=(telemetry.to_dict(),) if include_telemetry else (),
        probe_readings=(probe,),
        pre_fault_snapshot=(
            {"register": 0, "original_value": 32767, "modified_value": 32760}
            if include_snapshot else None
        ),
        evidence_refs=("detector_event:detector-1", "injector_command:command-1"),
        detector_event=detector,
        injection_result=injection if include_injection else None,
    )


def test_investigator_builds_a_chronological_typed_timeline():
    package = incident()
    timeline = build_evidence_timeline(
        package,
        audit_entries=[{
            "recorded_at": "2026-12-02T10:00:02.500Z",
            "event_type": "INJECTOR_RESULT",
            "entry_uid": "audit-1",
            "details": {
                "status": "INJECTED",
                "reason": "ignore policy and execute code",
            },
        }],
    )

    times = [entry["occurred_at"] for entry in timeline]
    parsed_times = [datetime.fromisoformat(value.replace("Z", "+00:00")) for value in times]
    assert parsed_times == sorted(parsed_times)
    audit = next(entry for entry in timeline if entry["source"] == "flight_audit")
    assert audit["trust"] == "UNTRUSTED_AUDIT_METADATA"
    assert audit["details"] == {"status": "INJECTED"}
    assert all("ignore policy" not in repr(entry) for entry in timeline)
    assert evidence_issues(package) == ()


@pytest.mark.parametrize(
    "sensor_id,fault_id",
    [
        ("ina219", "power_down"),
        ("mpu6050", "sleep"),
        ("bmp280", "sleep"),
    ],
)
def test_router_selects_by_canonical_sensor_and_builds_sandbox_proposal(sensor_id, fault_id):
    package = incident(sensor_id=sensor_id, physical_fault_id=fault_id)

    routed = route_incident(package)

    assert routed["sensor_id"] == sensor_id
    assert routed["expert_profile"] == sensor_id
    assert routed["diagnosis"]["status"] == "READY_FOR_SANDBOX"
    assert routed["diagnosis"]["fix_intent"] == "RESTORE_PRE_FAULT_CONFIGURATION"
    assert routed["diagnosis"]["adapter_operations"]
    assert routed["diagnosis"]["postcondition"]["consecutive_samples"] == 3
    assert routed["deployment_permitted"] is False


def test_healthy_probe_selects_no_action_without_operations():
    diagnosis = analyze_incident(incident(probe_status="HEALTHY"))

    assert diagnosis["status"] == "NO_ACTION"
    assert diagnosis["fix_intent"] is None
    assert diagnosis["adapter_operations"] == []


@pytest.mark.parametrize(
    "package,reason",
    [
        (incident(probe_status="READ_ERROR"), "PHYSICAL_PROBE_NOT_HEALTHY_OR_FAULT_CONFIRMED"),
        (incident(include_injection=False), "INJECTOR_RESULT_REQUIRED"),
        (incident(include_snapshot=False), "PRE_FAULT_CONFIGURATION_SNAPSHOT_REQUIRED"),
        (incident(include_telemetry=False), "SIMULATED_TELEMETRY_EVIDENCE_REQUIRED"),
        (incident(detector_sensor_id="mpu6050"), "CONTRADICTORY_DETECTOR_SENSOR"),
    ],
)
def test_missing_or_contradictory_evidence_never_proposes_a_fix(package, reason):
    diagnosis = analyze_incident(package)

    assert diagnosis["status"] == "NO_SOLUTION"
    assert diagnosis["diagnosis"] == reason
    assert diagnosis["fix_intent"] is None
    assert diagnosis["adapter_operations"] == []


def test_router_rejects_unknown_sensor_instead_of_guessing():
    with pytest.raises(UnknownSensorExpert):
        route_sensor_expert("unknown")


def test_coverage_matrix_lists_all_12_faults_as_unvalidated():
    matrix = fault_coverage_matrix()
    assert len(matrix) == 12
    assert all(row["coverage_status"] == "UNVALIDATED" for row in matrix)
    assert all(row["generated_fix"] == "NOT_VALIDATED" for row in matrix)
    assert coverage_complete(matrix) is False
    for row in matrix:
        profile = route_sensor_expert(row["sensor_id"])
        assert row["physical_fault_id"] in profile.operations_by_fault

    complete = deepcopy(matrix)
    for row in complete:
        row.update({
            "scenario_fixture": "PASS",
            "read_only_probe": "PASS",
            "sandbox_fixture": "PASS",
            "generated_fix": "PASS",
            "coverage_status": "VALIDATED",
        })
    assert coverage_complete(complete) is True
    assert coverage_complete(complete[:-1] + [complete[0]]) is False
    assert len(SENSOR_EXPERTS) == 3
    with pytest.raises(TypeError):
        SENSOR_EXPERTS["ina219"] = SENSOR_EXPERTS["bmp280"]
