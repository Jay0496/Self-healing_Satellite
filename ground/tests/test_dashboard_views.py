import json
from pathlib import Path

from ground.ingestion.receiver import GroundStore
from ground.storage.audit_store import GroundAuditStore
from ground.storage.dashboard_views import DASHBOARD_VIEWS, create_dashboard_views
from shared.protocol import (
    FaultInjectionResult,
    IncidentPackage,
    SensorProbeReading,
    TelemetryRecord,
    incident_event_uid,
)


def _build_incident_event(telemetry: TelemetryRecord) -> dict:
    probe = SensorProbeReading(
        scenario_id="scenario-1",
        sensor_id="ina219",
        observed_at="2026-12-03T10:00:03Z",
        status="FAULTED",
        values={"bus_voltage_v": 0.0},
        units={"bus_voltage_v": "V"},
        sample_sequence=1,
    )
    injection = FaultInjectionResult(
        command_id="command-1",
        scenario_id="scenario-1",
        sensor_id="ina219",
        physical_fault_id="power_down",
        status="INJECTED",
        occurred_at="2026-12-03T10:00:02Z",
        register=0,
        original_value=32767,
        modified_value=32760,
    )
    package = IncidentPackage(
        incident_id="incident-1",
        scenario_id="scenario-1",
        event_type="NO_SOLUTION",
        reason="NO_INSTALLED_FIX",
        created_at="2026-12-03T10:00:04Z",
        sensor_id="ina219",
        signal="Battery_Voltage",
        simulated_fault="voltage_stuck",
        physical_fault_id="power_down",
        fsm_version="fsm-base",
        attempt_count=0,
        telemetry_window=(telemetry.to_dict(),),
        probe_readings=(probe,),
        pre_fault_snapshot={
            "register": 0,
            "original_value": 32767,
            "modified_value": 32760,
        },
        evidence_refs=("ground_generation:1",),
        injection_result=injection,
    )
    return {
        "event_uid": incident_event_uid(package, ground_generation=1),
        "event_time": package.created_at,
        "state": package.event_type,
        "message": json.dumps(
            package.to_dict(),
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ),
    }


def test_dashboard_views_project_the_ground_lifecycle(tmp_path):
    store = GroundStore(Path(tmp_path) / "ground.sqlite3")
    telemetry = TelemetryRecord(
        run_id="run-1",
        sample_id="sample-1",
        sequence=1,
        sensor_id="ina219",
        signal="Battery_Voltage",
        value=4.2,
        unit="mV",
        measurement_time="2026-12-03T10:00:00Z",
        publish_time="2026-12-03T10:00:00Z",
        source="simulator",
        transform_id="fault_voltage_stuck_v1",
        provenance="fault_injected",
    )
    store.ingest([telemetry.to_dict()])
    incident_event = _build_incident_event(telemetry)
    store.ingest_events([incident_event])
    assert store.claim_incident_job(incident_event["event_uid"])
    assert store.finish_incident_job(incident_event["event_uid"], success=True)
    store.record_agent_run(
        event_uid=incident_event["event_uid"],
        incident_id="incident-1",
        status="READY_FOR_REVIEW",
        bundle_id="bundle-1",
        sensor_id="ina219",
        physical_fault_id="power_down",
        provider_mode="fixture",
        provider_model="fixture-template-v1",
        sandbox_report={
            "status": "PASS",
            "passed": 4,
            "failed": 0,
            "skipped": 0,
            "image_digest": "sha256:" + "a" * 64,
        },
        candidate_path="/tmp/candidate",
    )
    store.record_bundle_approval(
        bundle_id="bundle-1",
        incident_id="incident-1",
        scenario_id="scenario-1",
        sensor_id="ina219",
        physical_fault_id="power_down",
        base_fsm_version="fsm-base",
        fsm_version="fsm-next",
        recovery_sha256="a" * 64,
        package_sha256="b" * 64,
        approval_status="APPROVED_SIGNED",
        approved_by="operator-test",
        approved_at="2026-12-03T10:01:00Z",
    )
    store.record_bundle_transfer(
        bundle_id="bundle-1",
        incident_id="incident-1",
        sensor_id="ina219",
        physical_fault_id="power_down",
        base_fsm_version="fsm-base",
        fsm_version="fsm-next",
        package_sha256="b" * 64,
        tailscale_host="pi.example.ts.net",
        remote_archive="/staging/bundle-1.tar.gz",
    )
    assert store.record_bundle_activation(
        bundle_id="bundle-1", activation_status="ACTIVE"
    )
    assert store.record_bundle_retry(
        bundle_id="bundle-1", retry_status="FIX_VERIFIED"
    )

    telemetry_row = store.db.execute(
        "SELECT sensor_id, signal, value, provenance FROM v_dashboard_telemetry"
    ).fetchone()
    assert telemetry_row == ("ina219", "Battery_Voltage", 4.2, "fault_injected")

    probe_row = store.db.execute(
        "SELECT incident_id, sensor_id, status, sample_sequence FROM v_dashboard_sensor_probe"
    ).fetchone()
    assert probe_row == ("incident-1", "ina219", "FAULTED", 1)

    fsm_row = store.db.execute(
        "SELECT incident_id, sensor_id, physical_fault_id FROM v_dashboard_fsm_events"
    ).fetchone()
    assert fsm_row == ("incident-1", "ina219", "power_down")

    incident_row = store.db.execute(
        "SELECT status, sensor_id, physical_fault_id FROM v_dashboard_incidents"
    ).fetchone()
    assert incident_row == ("RESOLVED", "ina219", "power_down")

    agent_row = store.db.execute(
        "SELECT status, sandbox_status, provider_mode FROM v_dashboard_agent_runs"
    ).fetchone()
    assert agent_row == ("READY_FOR_REVIEW", "PASS", "fixture")

    bundle_row = store.db.execute(
        """SELECT approval_status, transfer_status, activation_status, retry_status
           FROM v_dashboard_bundles"""
    ).fetchone()
    assert bundle_row == ("APPROVED_SIGNED", "TRANSFERRED", "ACTIVE", "FIX_VERIFIED")

    status_row = store.db.execute(
        "SELECT open_incidents, pending_incident_jobs, active_bundle_id FROM v_dashboard_status"
    ).fetchone()
    assert status_row == (0, 0, "bundle-1")

    audit = GroundAuditStore(Path(tmp_path) / "ground.sqlite3")
    assert audit.count() == 0
    assert store.db.execute("SELECT COUNT(*) FROM v_dashboard_audit").fetchone()[0] == 0

    assert create_dashboard_views(store.db) == tuple(DASHBOARD_VIEWS)
    store.db.close()
    audit.close()
