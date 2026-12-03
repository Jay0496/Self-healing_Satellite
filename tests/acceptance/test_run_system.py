import json
import time
from datetime import datetime, timedelta, timezone

import pytest

from flight.fsm.bundle_installer import BundleInstallError
from flight.telemetry.pi_reader import default_sensor_policies
from ground.diagnosis.config import GroundAgentSettings
from scripts.acceptance.readiness import ReadinessError
from scripts.acceptance.run_system import (
    AcceptanceDeadlineExceeded,
    FixtureSandbox,
    main as run_system_main,
    run_acceptance,
    run_fault_matrix,
)
from shared.protocol import SensorProbeReading


@pytest.mark.parametrize(
    "sensor_id,physical_fault_id",
    [
        ("ina219", "power_down"),
        ("mpu6050", "x_disabled"),
        ("bmp280", "sleep"),
    ],
)
def test_simulated_acceptance_runs_the_full_pipeline_for_each_sensor(
    tmp_path, sensor_id, physical_fault_id
):
    report = run_acceptance(
        sensor_id=sensor_id,
        physical_fault_id=physical_fault_id,
        output_dir=tmp_path,
    )

    assert report["status"] == "PASS"
    assert report["mode"] == "simulated-mock-hardware"
    assert report["test_signer"] == "acceptance-test-signer"
    assert report["sensor_id"] == sensor_id
    assert report["physical_fault_id"] == physical_fault_id
    assert report["candidate_status"] == "READY_FOR_REVIEW"
    assert report["sandbox_report"]["status"] == "PASS"
    assert report["sandbox_report"]["failed"] == 0
    assert report["approval_status"] == "APPROVED_SIGNED"
    assert report["scenario_cleared"] == [report["scenario_id"]]
    assert "NO_SOLUTION" in report["fsm_events"]
    assert "FIX_VERIFIED" in report["fsm_events"]
    assert report["recovery_executor_result"]["status"] == "COMPLETED"
    assert report["fix_verified_probe"]["status"] == "HEALTHY"
    assert report["workspace"] is None
    assert report["disposition"] == "FIX_VERIFIED"
    assert report["queue_ack"]["pending_after"] == 0
    assert all(check["ok"] for check in report["checks"])
    assert report["audit_verification"]["ok"] is True
    assert "RECOVERY_BUNDLE_APPROVED" in report["audit_entries"]
    assert report["bundle_after"]["bundle_id"] == report["bundle"]["bundle_id"]

    saved = json.loads((tmp_path / f"{report['run_id']}.json").read_text(encoding="utf-8"))
    assert saved["bundle"]["package_sha256"] == report["bundle"]["package_sha256"]
    assert (tmp_path / f"{report['run_id']}.xml").is_file()
    assert json.loads((tmp_path / "acceptance.json").read_text(encoding="utf-8"))[
        "status"
    ] == "PASS"
    assert (tmp_path / "acceptance.xml").is_file()


def test_acceptance_rejects_an_unsupported_sensor_fault_pair(tmp_path):
    with pytest.raises(ValueError, match="unsupported fault"):
        run_acceptance(
            sensor_id="ina219",
            physical_fault_id="sleep",
            output_dir=tmp_path,
        )


def test_readiness_failure_is_reported_before_any_fault_is_injected(tmp_path):
    status = {
        "schema_version": 1,
        "role": "pi",
        "git_commit": "a" * 40,
        "probe_healthy": False,
        "probe": {"status": "FAULTED", "sensor_id": "ina219"},
        "active_faults": [],
        "injector": {"armed": True, "test_profile": True},
        "active_bundle": None,
        "tailnet": {"host_configured": True},
        "broker": {"reachable": True},
    }

    with pytest.raises(ReadinessError) as error:
        run_acceptance(
            output_dir=tmp_path,
            mode="hil",
            status=status,
            expected_commit="b" * 40,
        )

    assert "pi_probe_healthy" in error.value.failures
    reports = list(tmp_path.glob("acc-*.json"))
    assert len(reports) == 1
    saved = json.loads(reports[0].read_text(encoding="utf-8"))
    assert saved["status"] == "FAIL"
    assert saved["disposition"] == "READINESS_FAILED"
    assert saved["fsm_events"] == []
    assert saved["scenario_cleared"] == []


class SlowSandbox(FixtureSandbox):
    def run_candidate(self, candidate_dir, **kwargs):
        time.sleep(0.2)
        return super().run_candidate(candidate_dir, **kwargs)


def test_deadline_stops_the_run_without_clearing_the_scenario(tmp_path):
    with pytest.raises(AcceptanceDeadlineExceeded):
        run_acceptance(
            output_dir=tmp_path,
            sandbox_runner=SlowSandbox(),
            deadline_seconds=0.1,
        )

    reports = list(tmp_path.glob("acc-*.json"))
    assert len(reports) == 1
    saved = json.loads(reports[0].read_text(encoding="utf-8"))
    assert saved["status"] == "FAIL"
    assert saved["disposition"] == "SAFE_STOP"
    assert saved["scenario_cleared"] == []


def test_all_twelve_injector_fault_fixtures_pass_the_acceptance_pipeline(tmp_path):
    matrix = run_fault_matrix(output_dir=tmp_path, deadline_seconds=180)

    assert matrix["status"] == "PASS"
    assert matrix["fault_count"] == 12
    assert {(row["sensor_id"], row["physical_fault_id"]) for row in matrix["rows"]} == {
        ("ina219", "power_down"),
        ("ina219", "adc_disabled"),
        ("ina219", "calibration"),
        ("ina219", "zero_calibration"),
        ("mpu6050", "sleep"),
        ("mpu6050", "accel_disabled"),
        ("mpu6050", "x_disabled"),
        ("mpu6050", "y_disabled"),
        ("mpu6050", "z_disabled"),
        ("bmp280", "sleep"),
        ("bmp280", "temp_disabled"),
        ("bmp280", "pressure_disabled"),
    }
    assert all(row["status"] == "PASS" for row in matrix["rows"])
    assert json.loads((tmp_path / f"{matrix['matrix_id']}.json").read_text())[
        "fault_count"
    ] == 12


def test_hil_mode_refuses_to_run_without_a_pi_status_report(tmp_path):
    with pytest.raises(ReadinessError):
        run_acceptance(output_dir=tmp_path, mode="hil", status=None)
    report = json.loads((tmp_path / "acceptance.json").read_text(encoding="utf-8"))
    assert report["disposition"] == "READINESS_FAILED"
    assert report["scenario_cleared"] == []


def test_unreachable_pi_status_file_writes_a_fail_closed_report(tmp_path):
    status_path = tmp_path / "not-present.json"
    exit_code = run_system_main(
        [
            "--mode",
            "hil",
            "--status-file",
            str(status_path),
            "--output-dir",
            str(tmp_path),
        ]
    )

    report = json.loads((tmp_path / "acceptance.json").read_text(encoding="utf-8"))
    assert exit_code == 1
    assert report["status"] == "FAIL"
    assert report["disposition"] == "READINESS_FAILED"
    assert "pi_status_available" in {
        check["name"] for check in report["checks"] if not check["ok"]
    }
    assert report["fsm_events"] == []


def test_hil_status_snapshot_never_falls_through_to_mock_execution(tmp_path):
    status = {
        "schema_version": 1,
        "role": "pi",
        "git_commit": "a" * 40,
        "software_version": "0.1.0",
        "probe_healthy": True,
        "probe": {"status": "HEALTHY", "sensor_id": "ina219"},
        "active_faults": [],
        "injector": {"armed": True, "test_profile": True},
        "active_bundle": None,
        "tailnet": {"host_configured": True},
        "broker": {"reachable": True},
    }

    with pytest.raises(RuntimeError, match="live Pi FSM/control adapter"):
        run_acceptance(
            output_dir=tmp_path,
            mode="hil",
            status=status,
        )

    report = json.loads((tmp_path / "acceptance.json").read_text(encoding="utf-8"))
    assert report["status"] == "FAIL"
    assert report["disposition"] == "HIL_RUNTIME_UNAVAILABLE"
    assert report["fsm_events"] == []
    assert report["scenario_cleared"] == []
    assert report["bundle_after"] is None
    assert "no physical fault was requested" in report["failure"]


def test_live_ground_mode_without_a_key_fails_readiness_without_a_model_call(tmp_path):
    with pytest.raises(ReadinessError) as error:
        run_acceptance(
            output_dir=tmp_path,
            ground_mode="live",
            ground_settings=GroundAgentSettings(mode="live"),
        )

    assert "ground_model_available" in error.value.failures
    report = json.loads((tmp_path / "acceptance.json").read_text(encoding="utf-8"))
    assert report["disposition"] == "READINESS_FAILED"
    assert report["fsm_events"] == []
    assert report["scenario_cleared"] == []


def test_invalid_signed_bundle_stops_before_activation_or_clear(tmp_path, monkeypatch):
    def reject(*_args, **_kwargs):
        raise BundleInstallError("SIGNATURE_INVALID", "bundle signature rejected")

    monkeypatch.setattr(
        "scripts.acceptance.run_system.BundleInstaller.install", reject
    )

    with pytest.raises(BundleInstallError):
        run_acceptance(output_dir=tmp_path)

    report = json.loads((tmp_path / "acceptance.json").read_text(encoding="utf-8"))
    assert report["status"] == "FAIL"
    assert report["disposition"] == "SAFE_STOP"
    assert "signature rejected" in report["failure"]
    assert report["scenario_cleared"] == []
    assert report["bundle_after"] is None


class AlwaysFaultedProbe:
    """Probe that never leaves the faulted state, forcing safe hold."""

    def __init__(self, sensor_id):
        self.sensor_id = sensor_id
        self.sequence = 0

    def sample(self, scenario_id, sensor_id):
        self.sequence += 1
        bounds = default_sensor_policies()[sensor_id].signal_ranges
        observed_at = (
            datetime.now(timezone.utc).replace(microsecond=0)
            + timedelta(seconds=self.sequence)
        ).isoformat()
        return SensorProbeReading(
            scenario_id=scenario_id,
            sensor_id=sensor_id,
            observed_at=observed_at,
            status="FAULTED",
            values={name: value.minimum - 1.0 for name, value in bounds.items()},
            units={name: value.unit for name, value in bounds.items()},
            sample_sequence=self.sequence,
        )


def test_probe_that_stays_faulted_never_clears_the_scenario(tmp_path):
    with pytest.raises(AssertionError, match="did not verify"):
        run_acceptance(
            output_dir=tmp_path,
            sensor_probe=AlwaysFaultedProbe("ina219"),
        )

    report = json.loads((tmp_path / "acceptance.json").read_text(encoding="utf-8"))
    assert report["status"] == "FAIL"
    assert report["disposition"] == "SAFE_STOP"
    assert report["scenario_cleared"] == []
    assert "FIX_VERIFIED" not in report["fsm_events"]
