from pathlib import Path
from types import SimpleNamespace

import pytest

from flight.fsm.policy import FSMPolicy
from ground.diagnosis.worker import GroundIncidentWorker


class Store:
    def __init__(self, jobs):
        self.jobs = jobs

    def pending_incident_jobs(self, limit=20):
        return self.jobs[:limit]


class Agent:
    def __init__(self, result=None, exception=None):
        self.result = result or SimpleNamespace(
            incident_id="incident-1",
            status="READY_FOR_REVIEW",
            reason_code=None,
            candidate_dir=Path("candidates/incident-1/bundle-1"),
            bundle_id="bundle-1",
        )
        self.exception = exception
        self.calls = []

    def process_queued_job(self, store, event_uid, base_policy):
        self.calls.append((store, event_uid, base_policy.version))
        if self.exception:
            raise self.exception
        return self.result


def test_worker_claims_jobs_and_stops_at_operator_review():
    store = Store([{"event_uid": "event-1", "incident_id": "incident-1"}])
    agent = Agent()
    emitted = []
    policy = FSMPolicy(version="fsm-base")
    worker = GroundIncidentWorker(store, agent, policy, on_result=emitted.append)

    results = worker.process_once()

    assert len(results) == 1
    assert results[0]["status"] == "READY_FOR_REVIEW"
    assert results[0]["candidate_dir"] == str(Path("candidates/incident-1/bundle-1"))
    assert agent.calls == [(store, "event-1", "fsm-base")]
    assert emitted == list(results)
    assert "approval" not in results[0]
    assert "signature" not in results[0]


def test_worker_reports_a_bounded_failure_without_candidate_data():
    store = Store([{"event_uid": "event-2", "incident_id": "incident-2"}])
    worker = GroundIncidentWorker(
        store,
        Agent(exception=RuntimeError("provider detail")),
        FSMPolicy(version="fsm-base"),
        on_result=lambda _report: None,
    )

    result = worker.process_once()[0]

    assert result == {
        "event_uid": "event-2",
        "incident_id": "incident-2",
        "status": "WORKER_ERROR",
        "reason_code": "RuntimeError",
        "candidate_dir": None,
        "bundle_id": None,
    }


def test_worker_bounds_job_batch_size():
    worker = GroundIncidentWorker(
        Store([]),
        Agent(),
        FSMPolicy(version="fsm-base"),
        on_result=lambda _report: None,
    )

    with pytest.raises(ValueError, match=r"\[1, 100\]"):
        worker.process_once(limit=101)
