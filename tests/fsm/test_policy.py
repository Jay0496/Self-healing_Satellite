import pytest

from flight.fsm.policy import (
    FSMPolicy,
    FSMPolicyError,
    RecoveryRule,
    SUPPORTED_PHYSICAL_FAULTS,
)
from flight.fault_injection.injector import FAULTS


def rule(**overrides):
    values = {
        "sensor_id": "ina219",
        "physical_fault_id": "power_down",
        "bundle_id": "bundle-1",
        "recovery_entrypoint": "recovery/ina219/recover.py",
        "max_attempts": 2,
        "verify_samples": 3,
        "execution_timeout_seconds": 2.0,
        "verification_timeout_seconds": 5.0,
    }
    values.update(overrides)
    return RecoveryRule(**values)


def test_policy_json_round_trip_and_fixed_noop_boundary():
    policy = FSMPolicy(version="fsm-1", rules=(rule(),))

    decoded = FSMPolicy.from_json(policy.to_json())

    assert decoded == policy
    assert decoded.find_rule("ina219", "power_down") == rule()
    assert decoded.find_rule("mpu6050", "sleep") is None
    assert "NO_OP_STUB" not in decoded.to_json()


@pytest.mark.parametrize(
    "overrides",
    [
        {"recovery_entrypoint": "recovery/ina219/../mpu6050/recover.py"},
        {"recovery_entrypoint": "/recovery/ina219/recover.py"},
        {"physical_fault_id": "sleep"},
        {"sensor_id": "unknown"},
        {"max_attempts": 4},
        {"verify_samples": 0},
        {"execution_timeout_seconds": 2.1},
        {"verification_timeout_seconds": float("inf")},
    ],
)
def test_policy_rejects_unsafe_rule(overrides):
    with pytest.raises(FSMPolicyError):
        rule(**overrides).validate()


def test_policy_rejects_duplicate_rules_and_unknown_schema():
    with pytest.raises(FSMPolicyError, match="duplicate"):
        FSMPolicy(version="fsm-1", rules=(rule(), rule())).validate()

    payload = FSMPolicy(version="fsm-1").to_dict()
    payload["schema_version"] = True
    with pytest.raises(FSMPolicyError):
        FSMPolicy.from_dict(payload)


def test_generated_rules_cannot_lower_or_raise_the_trusted_retry_limit():
    policy = FSMPolicy(version="fsm-1")

    with pytest.raises(FSMPolicyError, match="trusted retry limit"):
        policy.with_rule(rule(max_attempts=2), version="fsm-2")

    active = FSMPolicy(version="fsm-1", rules=(rule(max_attempts=2),))
    with pytest.raises(FSMPolicyError, match="trusted retry limit"):
        active.with_rule(rule(max_attempts=3), version="fsm-2")


def test_policy_fault_allowlist_matches_injector_catalog():
    assert {
        sensor: frozenset(faults)
        for sensor, faults in FAULTS.items()
    } == SUPPORTED_PHYSICAL_FAULTS
    with pytest.raises(TypeError):
        SUPPORTED_PHYSICAL_FAULTS["ina219"] = frozenset()
