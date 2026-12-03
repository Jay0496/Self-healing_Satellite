import json

import pytest

from scripts.acceptance.run_system import run_acceptance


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
    assert report["approval_status"] == "APPROVED_SIGNED"
    assert report["scenario_cleared"] == [report["scenario_id"]]
    assert "NO_SOLUTION" in report["fsm_events"]
    assert "FIX_VERIFIED" in report["fsm_events"]
    assert report["recovery_executor_result"]["status"] == "COMPLETED"
    assert report["fix_verified_probe"]["status"] == "HEALTHY"
    assert report["workspace"] is None

    saved = json.loads((tmp_path / f"{report['run_id']}.json").read_text(encoding="utf-8"))
    assert saved["bundle"]["package_sha256"] == report["bundle"]["package_sha256"]


def test_acceptance_rejects_an_unsupported_sensor_fault_pair(tmp_path):
    with pytest.raises(ValueError, match="unsupported fault"):
        run_acceptance(
            sensor_id="ina219",
            physical_fault_id="sleep",
            output_dir=tmp_path,
        )
