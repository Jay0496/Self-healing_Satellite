import json
import tempfile
from pathlib import Path

import pytest

from ground.ingestion.receiver import GroundStore
from shared.protocol import IncidentPackage, incident_event_uid


def build_event(
    *,
    event_type="NO_SOLUTION",
    generation=1,
    attempt_count=0,
    bundle_id=None,
):
    created_at = f"2026-12-02T10:00:0{generation}Z"
    package = IncidentPackage(
        incident_id="incident-1",
        scenario_id="scenario-1",
        event_type=event_type,
        reason="NO_INSTALLED_FIX",
        created_at=created_at,
        sensor_id="ina219",
        signal="Battery_Voltage",
        simulated_fault="voltage_stuck",
        physical_fault_id="power_down",
        fsm_version="fsm-1",
        attempt_count=attempt_count,
        active_bundle_id=bundle_id,
        evidence_refs=(f"ground_generation:{generation}",),
    )
    return {
        "event_uid": incident_event_uid(package, ground_generation=generation),
        "event_time": created_at,
        "state": event_type,
        "message": json.dumps(
            package.to_dict(),
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ),
    }


def test_ground_persists_deduplicates_and_queues_no_solution_only(tmp_path):
    store = GroundStore(Path(tmp_path) / "ground.sqlite3")
    incident_event = build_event()
    normal_event = {
        "event_uid": "normal-event-1",
        "event_time": "2026-12-02T10:00:00Z",
        "state": "ANOMALY_DETECTED",
        "message": '{"event_id":"detector-1"}',
    }

    assert store.ingest_events([normal_event, incident_event]) == [
        "normal-event-1", incident_event["event_uid"]
    ]
    assert store.ingest_events([incident_event]) == [incident_event["event_uid"]]
    assert store.count_events() == 2
    assert store.count_incidents() == 1
    assert store.count_pending_incident_jobs() == 1
    jobs = store.pending_incident_jobs()
    assert len(jobs) == 1
    assert jobs[0]["event_uid"] == incident_event["event_uid"]
    assert jobs[0]["event_type"] == "NO_SOLUTION"

    assert store.claim_incident_job(incident_event["event_uid"])
    assert not store.claim_incident_job(incident_event["event_uid"])
    assert store.finish_incident_job(incident_event["event_uid"], success=True)
    assert store.count_pending_incident_jobs() == 0
    store.db.close()


def test_failed_approved_retry_updates_same_incident_and_queues_one_new_iteration(tmp_path):
    store = GroundStore(Path(tmp_path) / "ground.sqlite3")
    first = build_event()
    retry = build_event(
        event_type="NO_SOLUTION_AFTER_APPROVED_FIX",
        generation=2,
        attempt_count=1,
        bundle_id="bundle-1",
    )

    store.ingest_events([first])
    store.ingest_events([retry])

    assert store.count_incidents() == 1
    assert store.count_pending_incident_jobs() == 2
    with store.lock:
        latest = store.db.execute(
            "SELECT latest_event_type, ground_generation, status FROM incidents "
            "WHERE incident_id='incident-1'"
        ).fetchone()
        history = store.db.execute(
            "SELECT COUNT(*) FROM incident_events WHERE incident_id='incident-1'"
        ).fetchone()[0]
    assert latest == ("NO_SOLUTION_AFTER_APPROVED_FIX", 2, "UNRESOLVED")
    assert history == 2
    store.db.close()


def test_late_older_generation_does_not_replace_latest_incident(tmp_path):
    store = GroundStore(Path(tmp_path) / "ground.sqlite3")
    newer = build_event(
        event_type="NO_SOLUTION_AFTER_APPROVED_FIX",
        generation=2,
        attempt_count=1,
        bundle_id="bundle-1",
    )
    older = build_event()
    store.ingest_events([newer])
    store.ingest_events([older])

    with store.lock:
        latest = store.db.execute(
            "SELECT latest_event_type, ground_generation FROM incidents "
            "WHERE incident_id='incident-1'"
        ).fetchone()
    assert latest == ("NO_SOLUTION_AFTER_APPROVED_FIX", 2)
    assert store.count_pending_incident_jobs() == 2
    store.db.close()


def test_incident_is_durable_across_ground_store_restart(tmp_path):
    database = Path(tmp_path) / "ground.sqlite3"
    event = build_event()
    first = GroundStore(database)
    first.ingest_events([event])
    first.db.close()

    reopened = GroundStore(database)
    assert reopened.count_incidents() == 1
    assert reopened.count_pending_incident_jobs() == 1
    assert reopened.pending_incident_jobs()[0]["package"]["scenario_id"] == "scenario-1"
    reopened.db.close()


@pytest.mark.parametrize(
    "mutate",
    [
        lambda event: event.update({"state": "NO_SOLUTION_AFTER_APPROVED_FIX"}),
        lambda event: event.update({"event_uid": "not-the-package-id"}),
        lambda event: event.update({"message": "not-json"}),
        lambda event: event.update({"event_time": "2026-12-02T00:00:00Z"}),
    ],
)
def test_malformed_incident_is_rejected_without_partial_storage(tmp_path, mutate):
    store = GroundStore(Path(tmp_path) / "ground.sqlite3")
    event = build_event()
    mutate(event)

    with pytest.raises(ValueError):
        store.ingest_events([event])
    assert store.count_events() == 0
    assert store.count_incidents() == 0
    assert store.count_pending_incident_jobs() == 0
    store.db.close()
