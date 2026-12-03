import json

from flight.status import git_commit, software_version
from scripts.acceptance.run_system import REPO_ROOT
from scripts.final_demo import DemoCoordinator, preflight


def healthy_status(**overrides):
    value = {
        "schema_version": 1,
        "role": "pi",
        "git_commit": git_commit(REPO_ROOT),
        "software_version": software_version(REPO_ROOT),
        "probe_healthy": True,
        "probe": {"status": "HEALTHY", "sensor_id": "ina219"},
        "active_faults": [],
        "injector": {"armed": True, "test_profile": True},
        "active_bundle": None,
        "tailnet": {"host_configured": True},
        "broker": {"reachable": True},
    }
    value.update(overrides)
    return value


class FakeClock:
    def __init__(self, step=1.0):
        self.now = 0.0
        self.step = step

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def passing_runner(calls, clock, step=1.0):
    def run(**kwargs):
        calls.append((kwargs["sensor_id"], kwargs["physical_fault_id"]))
        clock.advance(step)
        scenario_id = f"scenario-{len(calls)}"
        return {
            "status": "PASS",
            "disposition": "FIX_VERIFIED",
            "run_id": f"run-{len(calls)}",
            "scenario_id": scenario_id,
            "incident_id": f"incident-{len(calls)}",
            "sensor_id": kwargs["sensor_id"],
            "physical_fault_id": kwargs["physical_fault_id"],
            "bundle": {"bundle_id": "bundle-1", "fsm_version": "fsm-2"},
            "sensor_probe_before": {"status": "HEALTHY"},
            "sensor_probe_after": {"status": "HEALTHY"},
            "sandbox_status": "PASS",
            "audit_verification": {"recorded": True, "entry_count": 1},
            "scenario_cleared": [scenario_id],
            "elapsed_seconds": 0.5,
        }

    return run


def test_preflight_checks_pi_probe_ground_audit_and_known_state(tmp_path):
    report = preflight(
        mode="hil",
        sensor_id="ina219",
        known_fault="power_down",
        unseen_fault="adc_disabled",
        status=healthy_status(
            active_bundle={
                "sensor_id": "ina219",
                "physical_fault_id": "power_down",
            }
        ),
        expected_commit=git_commit(REPO_ROOT),
        audit_db=tmp_path / "audit.db",
    )

    assert report["status"] == "PASS"
    assert report["failures"] == []
    assert all(check["ok"] for check in report["checks"])
    known = next(
        check for check in report["checks"] if check["name"] == "pi_known_bundle"
    )
    assert known["ok"] is True


def test_preflight_rejects_a_faulted_sensor_before_any_run():
    report = preflight(
        mode="simulated",
        sensor_id="ina219",
        unseen_fault="adc_disabled",
        status=healthy_status(
            probe_healthy=False,
            probe={"status": "FAULTED", "sensor_id": "ina219"},
        ),
    )

    assert report["status"] == "FAIL"
    assert "pi_probe_healthy" in report["failures"]


def test_preflight_live_mode_without_a_key_blocks_the_run():
    report = preflight(
        mode="simulated",
        ground_mode="live",
        ground_model="gemini-3.5-flash-lite",
        live_api_key_present=False,
    )

    assert report["status"] == "FAIL"
    assert "ground_model_available" in report["failures"]


def test_coordinator_forwards_ground_mode_to_each_scenario(tmp_path):
    clock = FakeClock()
    seen = []

    def runner(**kwargs):
        seen.append((kwargs["ground_mode"], kwargs["ground_settings"]))
        clock.advance(1)
        return {
            "status": "PASS",
            "disposition": "FIX_VERIFIED",
            "run_id": "run-1",
            "scenario_id": "scenario-1",
            "bundle": {"bundle_id": "bundle-1", "fsm_version": "fsm-2"},
            "scenario_cleared": ["scenario-1"],
        }

    report = DemoCoordinator(runner=runner, clock=clock).run(
        [{"label": "unseen", "sensor_id": "ina219", "physical_fault_id": "adc_disabled"}],
        output_dir=tmp_path,
        ground_mode="fixture",
    )

    assert report["status"] == "PASS"
    assert seen == [("fixture", None)]
    assert report["ground_mode"] == "fixture"


def test_coordinator_runs_known_then_unseen_and_writes_reports(tmp_path):
    clock = FakeClock()
    calls = []
    coordinator = DemoCoordinator(
        runner=passing_runner(calls, clock), clock=clock, deadline_seconds=180
    )

    report = coordinator.run(
        [
            {"label": "known", "sensor_id": "ina219", "physical_fault_id": "power_down"},
            {"label": "unseen", "sensor_id": "ina219", "physical_fault_id": "adc_disabled"},
        ],
        output_dir=tmp_path,
    )

    assert calls == [("ina219", "power_down"), ("ina219", "adc_disabled")]
    assert report["scenario_order"] == ["known", "unseen"]
    assert report["status"] == "PASS"
    assert report["disposition"] == "FIX_VERIFIED"
    assert report["scenarios"][0]["scenario_cleared"] == ["scenario-1"]
    assert json.loads((tmp_path / f"{report['run_id']}.json").read_text())[
        "disposition"
    ] == "FIX_VERIFIED"
    assert (tmp_path / f"{report['run_id']}.xml").is_file()


def test_coordinator_fails_closed_when_a_scenario_fails(tmp_path):
    clock = FakeClock()

    def runner(**kwargs):
        clock.advance(1)
        return {
            "status": "FAIL",
            "disposition": "SAFE_STOP",
            "failure": "sandbox failed",
            "scenario_cleared": [],
        }

    report = DemoCoordinator(runner=runner, clock=clock).run(
        [
            {"label": "known", "sensor_id": "ina219", "physical_fault_id": "power_down"},
            {"label": "unseen", "sensor_id": "ina219", "physical_fault_id": "adc_disabled"},
        ],
        output_dir=tmp_path,
    )

    assert report["status"] == "FAIL"
    assert report["disposition"] == "SAFE_STOP"
    assert report["scenario_order"] == ["known"]
    assert "sandbox failed" in report["failure"]
    assert report["scenarios"][0]["scenario_cleared"] == []


def test_coordinator_enforces_the_presentation_deadline(tmp_path):
    clock = FakeClock()
    calls = []
    coordinator = DemoCoordinator(
        runner=passing_runner(calls, clock, step=200),
        clock=clock,
        deadline_seconds=150,
    )

    report = coordinator.run(
        [
            {"label": "known", "sensor_id": "ina219", "physical_fault_id": "power_down"},
            {"label": "unseen", "sensor_id": "ina219", "physical_fault_id": "adc_disabled"},
        ],
        output_dir=tmp_path,
    )

    assert report["status"] == "FAIL"
    assert report["disposition"] == "SAFE_STOP"
    assert "DEADLINE_EXCEEDED" in report["failure"]
    assert len(calls) == 1
    assert report["scenario_order"] == ["known"]


def test_coordinator_does_not_clear_after_a_runner_exception(tmp_path):
    clock = FakeClock()

    def runner(**_kwargs):
        clock.advance(1)
        raise RuntimeError("SCP failed")

    report = DemoCoordinator(runner=runner, clock=clock).run(
        [{"label": "unseen", "sensor_id": "ina219", "physical_fault_id": "adc_disabled"}],
        output_dir=tmp_path,
    )

    assert report["status"] == "FAIL"
    assert report["disposition"] == "SAFE_STOP"
    assert report["scenarios"][0]["scenario_cleared"] == []
    assert "SCP failed" in report["failure"]
