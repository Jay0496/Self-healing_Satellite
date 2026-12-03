from dataclasses import dataclass

import pytest

from flight.fsm.engine import FSMEngine
from flight.fsm.policy import FSMPolicy, RecoveryRule
from shared.protocol import (
    FaultDetectionEvent,
    FaultInjectionResult,
    SensorProbeReading,
)

SCENARIO = "scenario-1"
INJECTION_AT = "2026-12-02T10:00:02Z"


def detection(
    *,
    event_id="event-1",
    scenario_id=SCENARIO,
    event_type="ANOMALY_DETECTED",
    sensor_id="ina219",
    score=10.0,
    threshold=2.0,
):
    return FaultDetectionEvent(
        event_id=event_id,
        run_id="run-1",
        event_type=event_type,
        observed_at="2026-12-02T10:00:01Z",
        signal="Battery_Voltage",
        sensor_id=sensor_id,
        subsystem="EPS_POWER",
        anomaly_score=score,
        threshold=threshold,
        channel_residual=5.0,
        scenario_id=scenario_id,
    )


def injection(
    *,
    status="INJECTED",
    sensor_id="ina219",
    physical_fault_id="power_down",
    scenario_id=SCENARIO,
):
    return FaultInjectionResult(
        command_id="command-1",
        scenario_id=scenario_id,
        sensor_id=sensor_id,
        physical_fault_id=physical_fault_id,
        status=status,
        occurred_at=INJECTION_AT,
        register=0 if status == "INJECTED" else None,
        original_value=32767 if status == "INJECTED" else None,
        modified_value=32760 if status == "INJECTED" else None,
        reason="test injection failed" if status != "INJECTED" else None,
    )


def probe(
    status="FAULTED",
    *,
    sequence=1,
    observed_at="2026-12-02T10:00:03Z",
    sensor_id="ina219",
):
    return SensorProbeReading(
        scenario_id=SCENARIO,
        sensor_id=sensor_id,
        observed_at=observed_at,
        status=status,
        values={} if status == "READ_ERROR" else {"bus_voltage_v": 0.0 if status == "FAULTED" else 7.6},
        units={} if status == "READ_ERROR" else {"bus_voltage_v": "V"},
        errors=("I2C unavailable",) if status == "READ_ERROR" else (),
        sample_sequence=sequence,
    )


def recovery_rule(**overrides):
    values = {
        "sensor_id": "ina219",
        "physical_fault_id": "power_down",
        "bundle_id": "bundle-1",
        "recovery_entrypoint": "recovery/ina219/recover.py",
        "max_attempts": 3,
        "verify_samples": 2,
        "execution_timeout_seconds": 2.0,
        "verification_timeout_seconds": 5.0,
    }
    values.update(overrides)
    return RecoveryRule(**values)


class Executor:
    def __init__(self, result=None, *, clock=None, exception=None):
        self.result = result or {"status": "COMPLETED"}
        self.calls = []
        self.clock = clock
        self.exception = exception

    def execute(self, rule, context, *, timeout_seconds):
        self.calls.append((rule, dict(context), timeout_seconds))
        if self.exception:
            raise self.exception
        if self.clock:
            self.clock.advance(3.0)
        return self.result


@dataclass
class FakeClock:
    now: float = 0.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def build_engine(*, policy=None, executor=None, clock=None, match_timeout=5.0):
    events = []
    incidents = []
    cleared = []
    engine = FSMEngine(
        policy or FSMPolicy(version="fsm-1"),
        executor or Executor(),
        event_sink=lambda kind, details: events.append((kind, details)),
        incident_sink=incidents.append,
        scenario_clear=cleared.append,
        clock=clock or FakeClock(),
        scenario_match_timeout_seconds=match_timeout,
    )
    return engine, events, incidents, cleared


def feed_confirmed_fault(engine):
    engine.handle_detection(detection())
    engine.handle_injection_result(injection())
    engine.handle_probe_reading(probe())


def test_unpaired_and_low_confidence_events_use_zero_write_noop():
    executor = Executor()
    engine, events, incidents, cleared = build_engine(executor=executor)

    engine.handle_detection(detection(scenario_id=None))
    engine.handle_detection(detection(event_id="weak", score=1.5))

    noops = [details for kind, details in events if kind == "FALSE_POSITIVE_NO_ACTION"]
    assert len(noops) == 2
    assert all(item["action"] == "NO_OP_STUB" for item in noops)
    assert all(item["sensor_writes"] == 0 for item in noops)
    assert executor.calls == []
    assert incidents == []
    assert cleared == []


def test_cleared_detector_event_noops_but_never_clears_physical_scenario():
    engine, events, _incidents, cleared = build_engine()
    engine.handle_detection(detection())
    engine.handle_injection_result(injection())

    engine.handle_detection(
        detection(event_id="clear-1", event_type="ANOMALY_CLEARED")
    )

    assert any(kind == "FALSE_POSITIVE_NO_ACTION" for kind, _ in events)
    assert cleared == []
    assert engine.state_for(SCENARIO) == "CONFIRMING"


def test_confirmed_fault_without_bundle_escalates_once_to_ground():
    executor = Executor()
    engine, events, incidents, cleared = build_engine(executor=executor)

    feed_confirmed_fault(engine)

    assert engine.state_for(SCENARIO) == "WAITING_FOR_GROUND_FIX"
    assert executor.calls == []
    assert len(incidents) == 1
    assert incidents[0]["reason"] == "NO_INSTALLED_FIX"
    assert incidents[0]["event_type"] == "NO_SOLUTION"
    assert incidents[0]["ground_pipeline_triggered"] is True
    assert any(kind == "NO_SOLUTION" for kind, _ in events)
    assert cleared == []

    engine.handle_probe_reading(probe(sequence=2, status="FAULTED"))
    assert len(incidents) == 1


def test_duplicate_injection_is_resolved_by_the_read_only_probe():
    executor = Executor()
    policy = FSMPolicy(version="fsm-1", rules=(recovery_rule(),))
    engine, events, incidents, cleared = build_engine(policy=policy, executor=executor)
    engine.handle_detection(detection())
    engine.handle_injection_result(injection(status="DUPLICATE_IGNORED"))
    engine.handle_probe_reading(probe())

    assert len(executor.calls) == 1
    assert engine.state_for(SCENARIO) == "VERIFYING"
    assert any(kind == "PHYSICAL_FAULT_RESULT" for kind, _ in events)
    assert incidents == []
    assert cleared == []


def test_installed_bundle_runs_then_requires_distinct_healthy_probe_samples():
    executor = Executor()
    policy = FSMPolicy(version="fsm-1", rules=(recovery_rule(),))
    engine, events, incidents, cleared = build_engine(policy=policy, executor=executor)

    feed_confirmed_fault(engine)
    assert engine.state_for(SCENARIO) == "VERIFYING"
    assert len(executor.calls) == 1
    assert executor.calls[0][1]["scenario_id"] == SCENARIO
    assert executor.calls[0][2] == 2.0
    assert executor.calls[0][1]["pre_fault_snapshot"] == {
        "register": 0,
        "original_value": 32767,
        "modified_value": 32760,
    }
    assert cleared == []

    engine.handle_probe_reading(probe(status="HEALTHY", sequence=2))
    engine.handle_probe_reading(probe(status="HEALTHY", sequence=2))
    assert engine.state_for(SCENARIO) == "VERIFYING"
    assert cleared == []

    engine.handle_probe_reading(probe(status="HEALTHY", sequence=3))

    assert engine.state_for(SCENARIO) == "MONITORING"
    assert cleared == [SCENARIO]
    assert incidents == []
    assert any(kind == "FIX_VERIFIED" for kind, _ in events)


def test_mismatched_detector_and_injector_sensors_never_run_bundle():
    executor = Executor()
    policy = FSMPolicy(version="fsm-1", rules=(recovery_rule(),))
    engine, _events, incidents, cleared = build_engine(policy=policy, executor=executor)
    engine.handle_detection(detection(sensor_id="mpu6050"))
    engine.handle_injection_result(injection())
    engine.handle_probe_reading(probe())

    assert executor.calls == []
    assert incidents[0]["reason"] == "DETECTOR_INJECTOR_SENSOR_MISMATCH"
    assert engine.state_for(SCENARIO) == "WAITING_FOR_GROUND_FIX"
    assert cleared == []


def test_read_error_and_faulted_probe_timeout_escalate_without_clear():
    engine, _events, incidents, cleared = build_engine(
        policy=FSMPolicy(version="fsm-1", rules=(recovery_rule(),))
    )
    engine.handle_detection(detection())
    engine.handle_injection_result(injection())
    engine.handle_probe_reading(probe(status="READ_ERROR"))
    assert incidents[0]["reason"] == "SENSOR_PROBE_READ_ERROR"
    assert cleared == []

    clock = FakeClock()
    timeout_engine, _events, timeout_incidents, _cleared = build_engine(
        policy=FSMPolicy(version="fsm-1", rules=(recovery_rule(),)),
        clock=clock,
    )
    feed_confirmed_fault(timeout_engine)
    assert timeout_engine.state_for(SCENARIO) == "VERIFYING"
    clock.advance(6)
    timeout_engine.tick()
    assert timeout_incidents[0]["reason"] == "PROBE_VERIFICATION_TIMEOUT"
    assert timeout_engine.state_for(SCENARIO) == "WAITING_FOR_GROUND_FIX"


@pytest.mark.parametrize(
    "executor",
    [
        Executor(result={"status": "FAILED", "reason": "recovery failed"}),
        Executor(exception=RuntimeError("boom")),
    ],
)
def test_executor_failure_or_exception_logs_no_solution(executor):
    engine, _events, incidents, cleared = build_engine(
        policy=FSMPolicy(version="fsm-1", rules=(recovery_rule(),)),
        executor=executor,
    )
    feed_confirmed_fault(engine)

    assert incidents[0]["reason"] in {
        "GENERATED_RECOVERY_FAILED", "GENERATED_RECOVERY_EXCEPTION"
    }
    assert engine.state_for(SCENARIO) == "WAITING_FOR_GROUND_FIX"
    assert cleared == []


def test_executor_timeout_is_detected_and_not_verified():
    clock = FakeClock()
    executor = Executor(clock=clock)
    engine, _events, incidents, cleared = build_engine(
        policy=FSMPolicy(version="fsm-1", rules=(recovery_rule(),)),
        executor=executor,
        clock=clock,
    )
    feed_confirmed_fault(engine)

    assert incidents[0]["reason"] == "GENERATED_RECOVERY_TIMEOUT"
    assert engine.state_for(SCENARIO) == "WAITING_FOR_GROUND_FIX"
    assert cleared == []


def test_approved_bundle_retries_same_incident_and_failed_retry_is_explicit():
    executor = Executor(result={"status": "FAILED", "reason": "test rejected"})
    engine, events, incidents, cleared = build_engine(executor=executor)
    feed_confirmed_fault(engine)
    original_incident_id = incidents[0]["incident_id"]

    engine.activate_approved_rule(
        recovery_rule(bundle_id="approved-1"),
        policy_version="fsm-2",
        scenario_id=SCENARIO,
    )
    assert executor.calls == []
    engine.handle_probe_reading(probe(status="FAULTED", sequence=2))

    assert len(executor.calls) == 1
    assert len(incidents) == 2
    assert incidents[1]["incident_id"] == original_incident_id
    assert incidents[1]["event_type"] == "NO_SOLUTION_AFTER_APPROVED_FIX"
    assert any(kind == "NO_SOLUTION_AFTER_APPROVED_FIX" for kind, _ in events)
    assert engine.state_for(SCENARIO) == "WAITING_FOR_GROUND_FIX"
    assert cleared == []


def test_bundle_for_wrong_sensor_or_fault_is_not_activated():
    engine, events, incidents, _cleared = build_engine()
    feed_confirmed_fault(engine)
    before_version = engine.policy.version

    engine.activate_approved_rule(
        recovery_rule(
            sensor_id="mpu6050",
            physical_fault_id="sleep",
            recovery_entrypoint="recovery/mpu6050/recover.py",
        ),
        policy_version="fsm-wrong",
        scenario_id=SCENARIO,
    )

    assert engine.policy.version == before_version
    assert engine.state_for(SCENARIO) == "WAITING_FOR_GROUND_FIX"
    assert len(incidents) == 1
    assert any(kind == "APPROVED_BUNDLE_TARGET_MISMATCH" for kind, _ in events)


def test_approved_bundle_does_not_run_if_probe_says_already_healthy():
    engine, events, incidents, cleared = build_engine()
    feed_confirmed_fault(engine)
    engine.handle_probe_reading(probe(status="HEALTHY", sequence=2))
    assert engine.state_for(SCENARIO) == "WAITING_FOR_GROUND_FIX"

    executor = engine.recovery_executor
    engine.activate_approved_rule(
        recovery_rule(bundle_id="approved-1"),
        policy_version="fsm-2",
        scenario_id=SCENARIO,
    )
    assert engine.state_for(SCENARIO) == "WAITING_FOR_GROUND_FIX"
    assert executor.calls == []

    engine.handle_probe_reading(probe(status="HEALTHY", sequence=3))
    engine.handle_probe_reading(probe(status="HEALTHY", sequence=4))
    engine.handle_probe_reading(probe(status="HEALTHY", sequence=5))

    assert incidents[0]["incident_id"]
    assert engine.state_for(SCENARIO) == "MONITORING"
    assert any(kind == "FIX_NOT_NEEDED" for kind, _ in events)
    assert any(kind == "FIX_VERIFIED" for kind, _ in events)
    assert cleared == [SCENARIO]


def test_approved_bundle_waits_for_a_fresh_matching_probe_and_retries():
    executor = Executor()
    engine, events, incidents, _cleared = build_engine(executor=executor)
    feed_confirmed_fault(engine)
    engine.activate_approved_rule(
        recovery_rule(bundle_id="approved-1"),
        policy_version="fsm-2",
        scenario_id=SCENARIO,
    )

    engine.handle_probe_reading(probe(status="READ_ERROR", sequence=2))
    assert executor.calls == []
    assert engine.state_for(SCENARIO) == "WAITING_FOR_GROUND_FIX"
    assert any(
        kind == "APPROVED_BUNDLE_WAITING_FOR_VALID_PROBE"
        for kind, _ in events
    )

    engine.handle_probe_reading(probe(status="FAULTED", sequence=3))
    assert len(executor.calls) == 1
    assert engine.state_for(SCENARIO) == "VERIFYING"
    assert incidents[0]["incident_id"] == executor.calls[0][1]["incident_id"]


def test_wrong_sensor_probe_cannot_count_as_post_recovery_health():
    engine, _events, incidents, cleared = build_engine(
        policy=FSMPolicy(version="fsm-1", rules=(recovery_rule(),))
    )
    feed_confirmed_fault(engine)

    for sequence in (2, 3, 4):
        engine.handle_probe_reading(
            probe(status="HEALTHY", sequence=sequence, sensor_id="mpu6050")
        )

    assert engine.state_for(SCENARIO) == "VERIFYING"
    assert cleared == []
    assert incidents == []


def test_stale_pre_injection_probe_cannot_start_recovery_or_clear_fault():
    clock = FakeClock()
    executor = Executor()
    engine, _events, incidents, cleared = build_engine(
        policy=FSMPolicy(version="fsm-1", rules=(recovery_rule(),)),
        executor=executor,
        clock=clock,
    )
    engine.handle_detection(detection())
    engine.handle_injection_result(injection())
    engine.handle_probe_reading(
        probe(status="FAULTED", observed_at="2026-12-02T10:00:01Z")
    )
    assert executor.calls == []

    clock.advance(6)
    engine.tick()
    assert incidents[0]["reason"] == "STALE_SENSOR_PROBE"
    assert cleared == []


def test_event_sink_failure_does_not_interrupt_fsm_decision():
    executor = Executor()
    engine = FSMEngine(
        FSMPolicy(version="fsm-1", rules=(recovery_rule(),)),
        executor,
        event_sink=lambda *_args: (_ for _ in ()).throw(RuntimeError("audit offline")),
    )
    feed_confirmed_fault(engine)

    assert engine.state_for(SCENARIO) == "VERIFYING"
    assert len(executor.calls) == 1
    assert engine.sink_errors


def test_ground_queue_failure_enters_safe_hold():
    engine = FSMEngine(
        FSMPolicy(version="fsm-1"),
        Executor(),
        incident_sink=lambda _incident: (_ for _ in ()).throw(RuntimeError("offline")),
    )
    feed_confirmed_fault(engine)

    assert engine.state_for(SCENARIO) == "SAFE_HOLD"


def test_ground_generation_limit_enters_safe_hold():
    engine, _events, incidents, _cleared = build_engine(
        policy=FSMPolicy(version="fsm-1", max_ground_generations=0),
    )
    feed_confirmed_fault(engine)

    assert engine.state_for(SCENARIO) == "SAFE_HOLD"
    assert incidents == []


def test_active_scenarios_reports_only_unfinished_bounded_context():
    engine, _events, _incidents, _cleared = build_engine()
    feed_confirmed_fault(engine)

    assert engine.active_scenarios() == (
        {
            "scenario_id": SCENARIO,
            "incident_id": engine.active_scenarios()[0]["incident_id"],
            "state": "WAITING_FOR_GROUND_FIX",
            "sensor_id": "ina219",
            "physical_fault_id": "power_down",
        },
    )

    engine.handle_probe_reading(probe(status="HEALTHY", sequence=2))
    engine.handle_probe_reading(probe(status="HEALTHY", sequence=3))
    engine.handle_probe_reading(probe(status="HEALTHY", sequence=4))

    assert engine.state_for(SCENARIO) == "MONITORING"
    assert engine.active_scenarios() == ()
