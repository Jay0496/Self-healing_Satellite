import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from flight.fsm.bundle_installer import BundleInstaller
from flight.fsm.engine import FSMEngine
from flight.fsm.incidents import persist_fsm_incident
from flight.fsm.mqtt_runtime import EdgeFSMRuntime, _persist_event
from flight.fsm.policy import FSMPolicy, RecoveryRule
from flight.storage.buffer import TelemetryBuffer
from shared.audit import AuditLog
from shared.protocol import (
    FaultDetectionEvent,
    FaultInjectionResult,
    SensorProbeReading,
)

SCENARIO = "scenario-runtime-1"


def detection():
    return FaultDetectionEvent(
        event_id="det-runtime-1",
        run_id="run-runtime-1",
        event_type="ANOMALY_DETECTED",
        observed_at="2026-12-03T10:00:00Z",
        signal="Battery_Voltage",
        sensor_id="ina219",
        subsystem="EPS",
        anomaly_score=9.0,
        threshold=2.0,
        channel_residual=4.0,
        evidence_sample_ids=("sample-runtime-1",),
        scenario_id=SCENARIO,
    )


def injection():
    return FaultInjectionResult(
        command_id="cmd-runtime-1",
        sensor_id="ina219",
        physical_fault_id="power_down",
        status="INJECTED",
        occurred_at="2026-12-03T10:00:01Z",
        scenario_id=SCENARIO,
        register=0,
        original_value=32767,
        modified_value=32760,
    )


class SequenceProbe:
    def __init__(self, statuses):
        self.statuses = iter(statuses)
        self.sequence = 0

    def sample(self, scenario_id, sensor_id):
        self.sequence += 1
        state = next(self.statuses, "HEALTHY")
        value = 0.0 if state == "FAULTED" else 7.6
        return SensorProbeReading(
            scenario_id=scenario_id,
            sensor_id=sensor_id,
            observed_at=f"2026-12-03T10:00:{self.sequence + 2:02d}+00:00",
            status=state,
            values={"bus_voltage_v": value},
            units={"bus_voltage_v": "V"},
            sample_sequence=self.sequence,
        )


class Executor:
    def __init__(self):
        self.calls = []

    def execute(self, rule, context, *, timeout_seconds):
        self.calls.append((rule.bundle_id, dict(context), timeout_seconds))
        return {"status": "COMPLETED"}


def create_runtime(tmp_path, *, with_rule, probe_statuses):
    private_key = Ed25519PrivateKey.generate()
    installer = BundleInstaller(tmp_path / "bundles", private_key.public_key())
    buffer = TelemetryBuffer(tmp_path / "flight.db")
    audit = AuditLog(tmp_path / "flight.db", chain_prefix="runtime-test")
    executor = Executor()
    cleared = []
    events = []
    rule = RecoveryRule(
        sensor_id="ina219",
        physical_fault_id="power_down",
        bundle_id="bundle-runtime-1",
        recovery_entrypoint="recovery/ina219/recover.py",
        max_attempts=3,
        verify_samples=2,
        execution_timeout_seconds=2.0,
        verification_timeout_seconds=5.0,
    )
    policy = FSMPolicy(
        version="fsm-runtime-1",
        rules=(rule,) if with_rule else (),
    )
    engine = FSMEngine(
        policy,
        executor,
        event_sink=lambda kind, details: (
            events.append((kind, details)),
            _persist_event(buffer, audit, kind, details),
        ),
        incident_sink=lambda details: persist_fsm_incident(
            buffer, audit, details
        ),
        scenario_clear=cleared.append,
    )
    runtime = EdgeFSMRuntime(
        engine,
        SequenceProbe(probe_statuses),
        buffer,
        audit,
        installer,
    )
    return runtime, buffer, audit, executor, cleared, events


def test_runtime_connects_events_to_fixed_executor_and_probe_clear(tmp_path):
    runtime, buffer, audit, executor, cleared, events = create_runtime(
        tmp_path,
        with_rule=True,
        probe_statuses=("FAULTED", "FAULTED", "HEALTHY", "HEALTHY"),
    )
    try:
        runtime.handle_detection(detection())
        runtime.handle_injection_result(injection())
        runtime.tick()
        runtime.tick()

        assert executor.calls
        assert runtime.engine.state_for(SCENARIO) == "MONITORING"
        assert cleared == [SCENARIO]
        assert any(kind == "FIX_VERIFIED" for kind, _details in events)
        assert audit.verify()["ok"] is True
    finally:
        buffer.close()
        audit.close()


def test_runtime_durably_queues_unresolved_incident_for_ground(tmp_path):
    runtime, buffer, audit, executor, cleared, events = create_runtime(
        tmp_path,
        with_rule=False,
        probe_statuses=("FAULTED", "FAULTED"),
    )
    try:
        runtime.handle_detection(detection())
        runtime.handle_injection_result(injection())

        pending = buffer.pending_events()
        incidents = [item for item in pending if item["state"] == "NO_SOLUTION"]
        assert len(incidents) == 1
        package = json.loads(incidents[0]["message"])
        assert package["scenario_id"] == SCENARIO
        assert package["physical_fault_id"] == "power_down"
        assert runtime.engine.state_for(SCENARIO) == "WAITING_FOR_GROUND_FIX"
        assert executor.calls == []
        assert cleared == []
        assert audit.verify()["ok"] is True
        assert any(kind == "NO_SOLUTION" for kind, _details in events)
    finally:
        buffer.close()
        audit.close()
