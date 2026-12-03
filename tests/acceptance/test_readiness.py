import pytest

from scripts.acceptance.readiness import (
    ReadinessError,
    build_readiness_checks,
    check_ground_configuration,
    require_ready,
)


def status(**overrides):
    value = {
        "schema_version": 1,
        "role": "pi",
        "git_commit": "a" * 40,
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


def test_all_required_hil_checks_pass_before_injection():
    checks = build_readiness_checks(
        status(),
        sensor_id="ina219",
        physical_fault_id="power_down",
        expected_commit="a" * 40,
        require_test_profile=True,
        require_injector_armed=True,
        require_no_active_faults=True,
        forbid_active_bundle=True,
        require_tailnet=True,
        require_broker=True,
    )

    assert all(check.ok for check in checks)
    assert require_ready(checks) == checks


def test_any_unhealthy_or_unready_pi_check_blocks_the_run():
    checks = build_readiness_checks(
        status(
            probe_healthy=False,
            probe={"status": "FAULTED", "sensor_id": "ina219"},
            active_faults=[{"sensor_id": "ina219", "physical_fault_id": "power_down"}],
            injector={"armed": False, "test_profile": False},
        ),
        sensor_id="ina219",
        physical_fault_id="power_down",
        expected_commit="b" * 40,
        require_test_profile=True,
        require_injector_armed=True,
        require_no_active_faults=True,
    )

    failed = {check.name for check in checks if not check.ok}
    assert failed == {
        "pi_probe_healthy",
        "pi_commit",
        "pi_injector_test_profile",
        "pi_injector_armed",
        "pi_no_active_faults",
    }
    with pytest.raises(ReadinessError) as error:
        require_ready(checks)
    assert "pi_probe_healthy" in error.value.failures


def test_known_scenario_requires_matching_active_bundle_and_unseen_forbids_it():
    with_bundle = status(
        active_bundle={"sensor_id": "ina219", "physical_fault_id": "power_down"}
    )
    known = build_readiness_checks(
        with_bundle,
        sensor_id="ina219",
        physical_fault_id="power_down",
        require_active_bundle=True,
    )
    unseen = build_readiness_checks(
        with_bundle,
        sensor_id="ina219",
        physical_fault_id="power_down",
        forbid_active_bundle=True,
    )

    assert all(check.ok for check in known)
    assert [check.name for check in unseen if not check.ok] == ["pi_unseen_has_no_bundle"]


def test_missing_status_and_ground_model_checks_are_explicit():
    checks = build_readiness_checks(
        None, sensor_id="ina219", physical_fault_id="power_down"
    )
    assert [check.name for check in checks if not check.ok] == ["pi_status_available"]

    ground = check_ground_configuration(
        mode="live",
        model="gemini-3.5-flash-lite",
        api_key_present=False,
        sandbox_image_ready=False,
        audit_chain_ok=False,
    )
    assert {check.name for check in ground if not check.ok} == {
        "ground_model_available",
        "ground_sandbox_image",
        "ground_audit_chain",
    }
