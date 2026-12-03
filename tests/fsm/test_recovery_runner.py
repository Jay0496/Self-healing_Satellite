from types import SimpleNamespace

import pytest

from flight.fsm.policy import RecoveryRule
from flight.fsm.recovery_runner import FixedPathRecoveryExecutor, RecoveryExecutionError

SENSOR = "ina219"
FAULT = "power_down"


def rule(bundle_id="bundle-runner-1"):
    return RecoveryRule(
        sensor_id=SENSOR,
        physical_fault_id=FAULT,
        bundle_id=bundle_id,
        recovery_entrypoint=f"recovery/{SENSOR}/recover.py",
        max_attempts=1,
        verify_samples=3,
        execution_timeout_seconds=2.0,
        verification_timeout_seconds=5.0,
    )


class InstallerStub:
    def __init__(self, directory, active_rule):
        self.directory = directory
        self.active_rule = active_rule
        self.calls = []

    def load_approved_bundle(self, bundle_id):
        self.calls.append(bundle_id)
        return SimpleNamespace(directory=self.directory, rule=self.active_rule)


def bundle(tmp_path, source):
    directory = tmp_path / "approved" / "bundle-runner-1"
    path = directory / "recovery" / SENSOR / "recover.py"
    path.parent.mkdir(parents=True)
    path.write_text(source, encoding="utf-8")
    return directory


def context():
    return {
        "sensor_id": SENSOR,
        "physical_fault_id": FAULT,
        "pre_fault_snapshot": {"register": 0, "original_value": 8607},
    }


def executor(tmp_path, source, *, mock_registers=None):
    target = bundle(tmp_path, source)
    target_rule = rule()
    installer = InstallerStub(target, target_rule)
    return (
        FixedPathRecoveryExecutor(
            installer,
            adapter_mode="mock",
            mock_registers=mock_registers or {0: 8600},
        ),
        installer,
    )


def test_executor_runs_only_the_verified_fixed_path_with_mock_adapter(tmp_path):
    source = (
        "def recover(context, sensor_adapter):\n"
        "    register = context['pre_fault_snapshot']['register']\n"
        "    original = context['pre_fault_snapshot']['original_value']\n"
        "    if sensor_adapter.read_register(context['sensor_id'], register) != original:\n"
        "        sensor_adapter.write_register(context['sensor_id'], register, original)\n"
        "    return {'status': 'COMPLETED'}\n"
    )
    runner, installer = executor(tmp_path, source)

    result = runner.execute(rule(), context(), timeout_seconds=2.0)

    assert result["status"] == "COMPLETED"
    assert result["writes"] == [{"sensor_id": SENSOR, "register": 0, "value": 8607}]
    assert result["registers"] == {"0": 8607}
    assert installer.calls == ["bundle-runner-1"]


def test_executor_rejects_a_rule_that_differs_from_the_verified_bundle(tmp_path):
    runner, _ = executor(tmp_path, "def recover(context, adapter):\n    return {'status': 'COMPLETED'}\n")
    other = RecoveryRule(
        sensor_id=SENSOR,
        physical_fault_id="calibration",
        bundle_id="bundle-runner-1",
        recovery_entrypoint=f"recovery/{SENSOR}/recover.py",
        max_attempts=1,
        verify_samples=3,
        execution_timeout_seconds=2.0,
        verification_timeout_seconds=5.0,
    )

    with pytest.raises(RecoveryExecutionError) as error:
        runner.execute(other, context(), timeout_seconds=2.0)
    assert error.value.reason == "RECOVERY_RULE_MISMATCH"


def test_executor_enforces_a_process_deadline(tmp_path):
    runner, _ = executor(
        tmp_path,
        "def recover(context, sensor_adapter):\n    while True:\n        pass\n",
    )
    with pytest.raises(RecoveryExecutionError) as error:
        runner.execute(rule(), context(), timeout_seconds=0.3)
    assert error.value.reason == "RECOVERY_TIMEOUT"


def test_executor_returns_failed_status_without_claiming_success(tmp_path):
    runner, _ = executor(
        tmp_path,
        "def recover(context, sensor_adapter):\n    return {'status': 'FAILED'}\n",
    )
    result = runner.execute(rule(), context(), timeout_seconds=2.0)
    assert result["status"] == "FAILED"
    assert result["reason"] == "RECOVERY_DID_NOT_COMPLETE"


def test_executor_reports_invalid_entrypoint_result(tmp_path):
    runner, _ = executor(
        tmp_path,
        "def recover(context, sensor_adapter):\n    return {'not': 'a result'}\n",
    )
    result = runner.execute(rule(), context(), timeout_seconds=2.0)
    assert result["status"] == "FAILED"
    assert result["reason"] == "RECOVERY_DID_NOT_COMPLETE"


def test_executor_requires_hardware_adapter_by_default(tmp_path):
    with pytest.raises(ValueError, match="requires initial registers"):
        FixedPathRecoveryExecutor(
            InstallerStub(tmp_path, rule()),
            adapter_mode="mock",
        )
