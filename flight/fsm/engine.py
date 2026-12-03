"""Deterministic edge FSM for correlated simulator and physical sensor faults."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Mapping, Protocol
from uuid import uuid4

from flight.fsm.no_op_stub import run_no_op_stub
from flight.fsm.policy import FSMPolicy, RecoveryRule
from shared.protocol import (
    FaultDetectionEvent,
    FaultInjectionResult,
    SensorProbeReading,
)

EventSink = Callable[[str, dict[str, Any]], None]
IncidentSink = Callable[[dict[str, Any]], None]
ScenarioClear = Callable[[str], None]
NO_ACTION_HEALTHY_SAMPLES_REQUIRED = 3


class RecoveryExecutor(Protocol):
    """Runs one verified, installed recovery bundle on the edge."""

    def execute(
        self,
        rule: RecoveryRule,
        context: Mapping[str, Any],
        *,
        timeout_seconds: float,
    ) -> Mapping[str, Any]:
        """Return a structured result whose status is COMPLETED or FAILED.

        The executor must enforce the timeout itself (for example with the
        bundle runner's subprocess deadline); the FSM cannot preempt a blocked
        synchronous implementation.
        """


@dataclass(slots=True)
class _Scenario:
    scenario_id: str
    created_monotonic: float
    incident_id: str = field(default_factory=lambda: uuid4().hex)
    state: str = "CONFIRMING"
    detection: FaultDetectionEvent | None = None
    injection: FaultInjectionResult | None = None
    latest_probe: SensorProbeReading | None = None
    rule: RecoveryRule | None = None
    pending_rule: RecoveryRule | None = None
    attempts: int = 0
    ground_generations: int = 0
    healthy_samples: int = 0
    last_probe_sequence: int | None = None
    verification_start_sequence: int | None = None
    verification_deadline: float | None = None
    approved_retry_attempted: bool = False
    completed: bool = False


class FSMEngine:
    """Small deterministic policy engine.

    It only executes an installed generated bundle after detector, injector,
    and read-only probe evidence agree on the same scenario and sensor. Model
    output cannot directly choose a Python path or invoke a sensor write.
    """

    def __init__(
        self,
        policy: FSMPolicy,
        recovery_executor: RecoveryExecutor,
        *,
        event_sink: EventSink | None = None,
        incident_sink: IncidentSink | None = None,
        scenario_clear: ScenarioClear | None = None,
        clock: Callable[[], float] = time.monotonic,
        scenario_match_timeout_seconds: float = 5.0,
    ) -> None:
        policy.validate()
        if not callable(getattr(recovery_executor, "execute", None)):
            raise TypeError("recovery_executor must implement execute(rule, context, timeout)")
        if not 0.1 <= scenario_match_timeout_seconds <= 30:
            raise ValueError("scenario_match_timeout_seconds must be in [0.1, 30]")
        self.policy = policy
        self.recovery_executor = recovery_executor
        self.event_sink = event_sink or (lambda _kind, _details: None)
        self.incident_sink = incident_sink or (lambda _details: None)
        self.scenario_clear = scenario_clear or (lambda _scenario_id: None)
        self.clock = clock
        self.scenario_match_timeout_seconds = scenario_match_timeout_seconds
        self._scenarios: dict[str, _Scenario] = {}
        self._unpaired_detections: set[str] = set()
        self.sink_errors: list[dict[str, str]] = []

    def state_for(self, scenario_id: str) -> str | None:
        context = self._scenarios.get(scenario_id)
        return context.state if context else None

    def active_scenarios(self) -> tuple[dict[str, str | None], ...]:
        """Return bounded scenario summaries for a supervised edge runtime."""
        return tuple(
            {
                "scenario_id": context.scenario_id,
                "incident_id": context.incident_id,
                "state": context.state,
                "sensor_id": self._physical_sensor_id(context),
                "physical_fault_id": self._physical_fault_id(context),
            }
            for context in self._scenarios.values()
            if not context.completed
        )

    def handle_detection(self, event: FaultDetectionEvent) -> None:
        """Consume a validated edge detection event."""
        event.validate()
        if event.event_type == "ANOMALY_CLEARED":
            self._emit("DETECTOR_ANOMALY_CLEARED", event.to_dict())
            # A cleared simulated score alone does not prove a physical sensor
            # recovered. The independent probe remains authoritative.
            self._run_no_op(
                reason="DETECTOR_ANOMALY_CLEARED",
                scenario_id=event.scenario_id,
                event=event,
            )
            return

        if (
            event.sensor_id is None
            or event.signal is None
            or event.anomaly_score is None
            or event.threshold is None
            or event.anomaly_score <= event.threshold
        ):
            self._run_no_op(
                reason="LOW_CONFIDENCE_OR_UNMAPPED_DETECTOR_EVENT",
                scenario_id=event.scenario_id,
                event=event,
            )
            return

        if event.scenario_id is None:
            if event.event_id in self._unpaired_detections:
                return
            self._unpaired_detections.add(event.event_id)
            self._run_no_op(
                reason="UNPAIRED_DETECTOR_EVENT",
                scenario_id=None,
                event=event,
            )
            return

        context = self._context(event.scenario_id)
        if context.completed or context.detection is not None:
            return
        context.detection = event
        self._transition(context, "CONFIRMING", {
            "reason": "ANOMALY_DETECTED",
            "sensor_id": event.sensor_id,
            "signal": event.signal,
            "event_id": event.event_id,
        })
        self._advance(context)

    def handle_injection_result(self, result: FaultInjectionResult) -> None:
        """Correlate the Pi's physical fault-injection acknowledgement."""
        result.validate()
        if result.scenario_id is None:
            self._emit("PHYSICAL_FAULT_RESULT_UNCORRELATED", result.to_dict())
            return
        context = self._context(result.scenario_id)
        if context.completed or context.injection is not None:
            return
        context.injection = result
        self._emit("PHYSICAL_FAULT_RESULT", result.to_dict())
        self._advance(context)

    def handle_probe_reading(self, reading: SensorProbeReading) -> None:
        """Consume a read-only sensor sample and verify recovery postconditions."""
        reading.validate()
        context = self._scenarios.get(reading.scenario_id)
        if context is None:
            self._emit("ORPHAN_SENSOR_PROBE", reading.to_dict())
            return
        if context.completed:
            return
        expected_sensor = self._physical_sensor_id(context)
        if expected_sensor is not None and reading.sensor_id != expected_sensor:
            self._event(context, "PROBE_SENSOR_MISMATCH_IGNORED", {
                "expected_sensor_id": expected_sensor,
                "observed_sensor_id": reading.sensor_id,
                "sample_sequence": reading.sample_sequence,
            })
            return
        if (
            context.last_probe_sequence is not None
            and reading.sample_sequence <= context.last_probe_sequence
        ):
            self._event(context, "DUPLICATE_SENSOR_PROBE_IGNORED", {
                "sample_sequence": reading.sample_sequence,
            })
            return
        context.last_probe_sequence = reading.sample_sequence
        context.latest_probe = reading

        if context.state == "VERIFYING":
            self._verify_recovery(context, reading)
            return
        if context.state == "WAITING_FOR_GROUND_FIX" and context.pending_rule:
            if not self._probe_is_after_injection(context, reading):
                self._event(context, "STALE_SENSOR_PROBE_IGNORED", {
                    "sample_sequence": reading.sample_sequence,
                })
                return
            if reading.status == "FAULTED":
                rule = context.pending_rule
                context.pending_rule = None
                context.healthy_samples = 0
                self._execute_recovery(context, rule, is_ground_retry=True)
            elif reading.status == "HEALTHY":
                context.healthy_samples += 1
                if context.healthy_samples >= NO_ACTION_HEALTHY_SAMPLES_REQUIRED:
                    self._mark_fix_not_needed(context, "SENSOR_HEALTHY_WHILE_WAITING")
            else:
                self._event(context, "APPROVED_BUNDLE_WAITING_FOR_VALID_PROBE", {
                    "status": reading.status,
                    "bundle_id": context.pending_rule.bundle_id,
                })
            return
        if (
            context.state == "WAITING_FOR_GROUND_FIX"
            and self._probe_is_after_injection(context, reading)
        ):
            if reading.status == "HEALTHY":
                context.healthy_samples += 1
                if context.healthy_samples >= NO_ACTION_HEALTHY_SAMPLES_REQUIRED:
                    self._mark_fix_not_needed(context, "SENSOR_HEALTHY_WHILE_WAITING")
            else:
                context.healthy_samples = 0
            return
        self._advance(context)

    def tick(self) -> None:
        """Apply scenario-match and recovery-verification timeouts."""
        now = self.clock()
        for context in tuple(self._scenarios.values()):
            if context.completed:
                continue
            if context.state == "VERIFYING":
                if (
                    context.verification_deadline is not None
                    and now >= context.verification_deadline
                ):
                    self._no_solution(context, "PROBE_VERIFICATION_TIMEOUT")
                continue
            if (
                context.state != "CONFIRMING"
                or now - context.created_monotonic < self.scenario_match_timeout_seconds
            ):
                continue
            if context.injection is None:
                if context.latest_probe and context.latest_probe.status == "HEALTHY":
                    self._run_no_op(
                        reason="PHYSICAL_INJECTION_NOT_CONFIRMED",
                        scenario_id=context.scenario_id,
                        event=context.detection,
                    )
                    context.completed = True
                    self._transition(
                        context, "MONITORING", {"scenario_id": context.scenario_id}
                    )
                elif context.latest_probe and context.latest_probe.status == "FAULTED":
                    self._no_solution(context, "INJECTION_RESULT_MISSING_SENSOR_FAULT_PRESENT")
                else:
                    self._no_solution(context, "SCENARIO_EVIDENCE_TIMEOUT")
            elif context.detection is None:
                if context.latest_probe and context.latest_probe.status == "FAULTED":
                    self._no_solution(context, "MODEL_MISSED_PHYSICAL_FAULT")
                else:
                    self._run_no_op(
                        reason="NO_DETECTOR_EVENT",
                        scenario_id=context.scenario_id,
                        event=None,
                    )
                    context.completed = True
                    self._transition(
                        context, "MONITORING", {"scenario_id": context.scenario_id}
                    )
            elif context.latest_probe is None:
                self._no_solution(context, "SENSOR_PROBE_TIMEOUT")
            elif not self._probe_is_after_injection(context, context.latest_probe):
                self._no_solution(context, "STALE_SENSOR_PROBE")

    def activate_approved_rule(
        self,
        rule: RecoveryRule,
        *,
        policy_version: str,
        scenario_id: str | None = None,
    ) -> None:
        """Apply a rule after the bundle receiver has verified approval.

        Signature/hash verification is performed by the bundle installer
        before this method is called.
        """
        rule.validate()
        context = self._scenarios.get(scenario_id) if scenario_id else None
        if scenario_id is not None:
            if context is None or context.completed:
                self._emit("FSM_POLICY_NOT_APPLIED_TO_INCIDENT", {
                    "scenario_id": scenario_id,
                    "reason": "INCIDENT_NOT_ACTIVE",
                    "bundle_id": rule.bundle_id,
                })
                return
            if context.state != "WAITING_FOR_GROUND_FIX":
                self._emit("FSM_POLICY_NOT_APPLIED_TO_INCIDENT", {
                    "scenario_id": scenario_id,
                    "state": context.state,
                    "bundle_id": rule.bundle_id,
                })
                return
            if (
                rule.sensor_id != self._physical_sensor_id(context)
                or rule.physical_fault_id != self._physical_fault_id(context)
            ):
                self._emit("APPROVED_BUNDLE_TARGET_MISMATCH", {
                    "scenario_id": scenario_id,
                    "bundle_id": rule.bundle_id,
                    "sensor_id": rule.sensor_id,
                    "physical_fault_id": rule.physical_fault_id,
                })
                return

        updated_policy = self.policy.with_rule(rule, version=policy_version)
        self.policy = updated_policy
        if context is not None:
            context.rule = rule
            context.pending_rule = rule
            context.approved_retry_attempted = True
            context.healthy_samples = 0
        self._emit("FSM_POLICY_ACTIVATED", {
            "fsm_version": self.policy.version,
            "bundle_id": rule.bundle_id,
            "sensor_id": rule.sensor_id,
            "physical_fault_id": rule.physical_fault_id,
        })
        if scenario_id is None:
            return
        assert context is not None
        self._event(context, "APPROVED_BUNDLE_AWAITING_FRESH_PROBE", {
            "bundle_id": rule.bundle_id,
            "scenario_id": scenario_id,
            "last_probe_sequence": context.last_probe_sequence,
        })

    def _context(self, scenario_id: str) -> _Scenario:
        context = self._scenarios.get(scenario_id)
        if context is None:
            context = _Scenario(
                scenario_id=scenario_id,
                created_monotonic=self.clock(),
            )
            self._scenarios[scenario_id] = context
        return context

    def _advance(self, context: _Scenario) -> None:
        if (
            context.completed
            or context.state in {
                "RECOVERING", "VERIFYING", "WAITING_FOR_GROUND_FIX", "SAFE_HOLD"
            }
        ):
            return
        if (
            context.detection is None
            or context.injection is None
            or context.latest_probe is None
        ):
            return

        detection = context.detection
        injection = context.injection
        probe = context.latest_probe
        if not self._probe_is_after_injection(context, probe):
            return
        physical_sensor = self._physical_sensor_id(context)

        if detection.sensor_id is None:
            self._no_solution(context, "UNMAPPED_DETECTOR_SENSOR")
            return
        if detection.sensor_id != physical_sensor:
            self._no_solution(context, "DETECTOR_INJECTOR_SENSOR_MISMATCH")
            return
        if probe.sensor_id != physical_sensor:
            self._no_solution(context, "PROBE_SENSOR_MISMATCH")
            return
        if injection.status == "DUPLICATE_IGNORED":
            if probe.status == "HEALTHY":
                self._event(context, "DUPLICATE_INJECTION_NOT_OBSERVED", {
                    "sensor_id": physical_sensor,
                    "physical_fault_id": injection.physical_fault_id,
                })
                self._run_no_op(
                    reason="DUPLICATE_INJECTION_NOT_OBSERVED_BY_PROBE",
                    scenario_id=context.scenario_id,
                    event=detection,
                )
                context.completed = True
                self._transition(
                    context, "MONITORING", {"scenario_id": context.scenario_id}
                )
                return
            if probe.status != "FAULTED":
                self._no_solution(context, "DUPLICATE_INJECTION_PROBE_ERROR")
                return
        elif injection.status != "INJECTED":
            if probe.status == "HEALTHY":
                self._event(context, "PHYSICAL_FAULT_INJECTION_FAILED", {
                    "status": injection.status,
                    "reason": injection.reason,
                })
                self._run_no_op(
                    reason="PHYSICAL_INJECTION_DID_NOT_APPLY",
                    scenario_id=context.scenario_id,
                    event=detection,
                )
                context.completed = True
                self._transition(context, "MONITORING", {"scenario_id": context.scenario_id})
            elif probe.status == "FAULTED":
                self._no_solution(context, "INJECTION_FAILED_BUT_SENSOR_FAULTED")
            else:
                self._no_solution(context, "INJECTION_FAILED_AND_PROBE_ERROR")
            return
        if probe.status == "READ_ERROR":
            self._no_solution(context, "SENSOR_PROBE_READ_ERROR")
            return
        if probe.status == "HEALTHY":
            # A reported register write that is not reflected in the independent
            # sensor probe is a mapping/injection issue, not a successful no-op.
            self._no_solution(context, "INJECTED_FAULT_NOT_OBSERVED_BY_PROBE")
            return
        if probe.status != "FAULTED":
            self._no_solution(context, "SENSOR_PROBE_STATUS_UNKNOWN")
            return

        rule = self.policy.find_rule(physical_sensor, injection.physical_fault_id)
        if rule is None:
            self._no_solution(context, "NO_INSTALLED_FIX")
            return
        self._execute_recovery(context, rule, is_ground_retry=False)

    def _execute_recovery(
        self,
        context: _Scenario,
        rule: RecoveryRule,
        *,
        is_ground_retry: bool,
    ) -> None:
        if context.attempts >= rule.max_attempts:
            self._no_solution(context, "RECOVERY_ATTEMPT_LIMIT")
            return

        context.attempts += 1
        if is_ground_retry:
            context.approved_retry_attempted = True
        context.rule = rule
        self._transition(context, "RECOVERING", {
            "sensor_id": rule.sensor_id,
            "physical_fault_id": rule.physical_fault_id,
            "bundle_id": rule.bundle_id,
            "attempt": context.attempts,
            "ground_retry": is_ground_retry,
        })
        execution_context = {
            "incident_id": context.incident_id,
            "scenario_id": context.scenario_id,
            "sensor_id": rule.sensor_id,
            "physical_fault_id": rule.physical_fault_id,
            "detection": context.detection.to_dict() if context.detection else None,
            "injection_result": context.injection.to_dict() if context.injection else None,
            "latest_probe": context.latest_probe.to_dict() if context.latest_probe else None,
            "pre_fault_snapshot": self._pre_fault_snapshot(context.injection),
            "attempt": context.attempts,
            "fsm_version": self.policy.version,
        }
        started = self.clock()
        try:
            result = self.recovery_executor.execute(
                rule,
                execution_context,
                timeout_seconds=rule.execution_timeout_seconds,
            )
        except Exception as exc:
            self._no_solution(context, "GENERATED_RECOVERY_EXCEPTION", extra={
                "error_type": type(exc).__name__,
                "error": str(exc)[:500],
            })
            return
        elapsed = max(0.0, self.clock() - started)
        if elapsed > rule.execution_timeout_seconds:
            self._no_solution(context, "GENERATED_RECOVERY_TIMEOUT", extra={
                "elapsed_seconds": round(elapsed, 4),
            })
            return
        if not isinstance(result, Mapping) or result.get("status") != "COMPLETED":
            self._no_solution(
                context,
                "GENERATED_RECOVERY_FAILED",
                extra=self._result_summary(result),
            )
            return

        context.healthy_samples = 0
        context.verification_start_sequence = context.last_probe_sequence
        context.verification_deadline = (
            self.clock() + rule.verification_timeout_seconds
        )
        self._transition(context, "VERIFYING", {
            "bundle_id": rule.bundle_id,
            "attempt": context.attempts,
            "elapsed_seconds": round(elapsed, 4),
        })
        self._event(context, "RECOVERY_CODE_COMPLETED", {
            "bundle_id": rule.bundle_id,
            "result": self._result_summary(result),
        })

    def _verify_recovery(
        self,
        context: _Scenario,
        reading: SensorProbeReading,
    ) -> None:
        rule = context.rule
        if rule is None:
            self._no_solution(context, "MISSING_ACTIVE_RECOVERY_RULE")
            return
        if (
            context.verification_start_sequence is not None
            and reading.sample_sequence <= context.verification_start_sequence
        ):
            return
        if reading.sensor_id != rule.sensor_id:
            self._no_solution(context, "PROBE_SENSOR_MISMATCH")
            return
        if reading.status == "HEALTHY":
            context.healthy_samples += 1
        else:
            context.healthy_samples = 0
        if context.healthy_samples >= rule.verify_samples:
            self._recovery_succeeded(context, reading)
        elif (
            context.verification_deadline is not None
            and self.clock() >= context.verification_deadline
        ):
            self._no_solution(context, "POSTCONDITION_FAILED")

    def _recovery_succeeded(
        self,
        context: _Scenario,
        reading: SensorProbeReading,
    ) -> None:
        rule = context.rule
        assert rule is not None
        details = {
            "incident_id": context.incident_id,
            "scenario_id": context.scenario_id,
            "sensor_id": rule.sensor_id,
            "physical_fault_id": rule.physical_fault_id,
            "bundle_id": rule.bundle_id,
            "attempt": context.attempts,
            "probe": reading.to_dict(),
        }
        self._transition(context, "MONITORING", details)
        self._event(context, "RECOVERY_SUCCEEDED", details)
        self._event(context, "FIX_VERIFIED", details)
        context.completed = True
        self._clear_simulated_scenario(context)

    def _no_solution(
        self,
        context: _Scenario,
        reason: str,
        *,
        extra: Mapping[str, Any] | None = None,
    ) -> None:
        if context.completed:
            return
        context.ground_generations += 1
        can_generate = (
            context.ground_generations <= self.policy.max_ground_generations
        )
        incident_event_type = (
            "NO_SOLUTION_AFTER_APPROVED_FIX"
            if context.approved_retry_attempted
            else "NO_SOLUTION"
        )
        details = self._incident_details(context, reason, extra=extra)
        details["event_type"] = incident_event_type
        details["ground_generation"] = context.ground_generations
        details["ground_pipeline_triggered"] = can_generate
        self._transition(
            context,
            "WAITING_FOR_GROUND_FIX" if can_generate else "SAFE_HOLD",
            {"reason": reason, "incident_id": context.incident_id},
        )
        self._event(context, incident_event_type, details)
        if can_generate:
            try:
                self.incident_sink(details)
            except Exception as exc:
                self._transition(context, "SAFE_HOLD", {
                    "reason": "GROUND_QUEUE_FAILED",
                    "incident_id": context.incident_id,
                })
                self._event(context, "GROUND_QUEUE_FAILED", {
                    "incident_id": context.incident_id,
                    "error_type": type(exc).__name__,
                    "error": str(exc)[:300],
                })
        else:
            self._event(context, "GROUND_GENERATION_LIMIT", details)

    def _mark_fix_not_needed(self, context: _Scenario, reason: str) -> None:
        result = run_no_op_stub(reason=reason, scenario_id=context.scenario_id)
        details = {
            "incident_id": context.incident_id,
            "bundle_id": context.rule.bundle_id if context.rule else None,
            "healthy_samples": context.healthy_samples,
            "verification_method": "consecutive_read_only_sensor_probes",
            **result,
        }
        self._event(context, "FIX_NOT_NEEDED", details)
        self._event(context, "FIX_VERIFIED", details)
        context.completed = True
        self._clear_simulated_scenario(context)
        self._transition(context, "MONITORING", {"scenario_id": context.scenario_id})

    def _run_no_op(
        self,
        *,
        reason: str,
        scenario_id: str | None,
        event: FaultDetectionEvent | None,
    ) -> None:
        result = run_no_op_stub(reason=reason, scenario_id=scenario_id)
        self._emit("FALSE_POSITIVE_NO_ACTION", {
            **result,
            "event_id": event.event_id if event else None,
            "sensor_id": event.sensor_id if event else None,
            "signal": event.signal if event else None,
        })

    def _incident_details(
        self,
        context: _Scenario,
        reason: str,
        *,
        extra: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        detection = context.detection
        injection = context.injection
        probe = context.latest_probe
        details: dict[str, Any] = {
            "incident_id": context.incident_id,
            "scenario_id": context.scenario_id,
            "reason": reason,
            "state": context.state,
            "sensor_id": self._physical_sensor_id(context),
            "signal": detection.signal if detection else None,
            "physical_fault_id": self._physical_fault_id(context),
            "attempt_count": context.attempts,
            "fsm_version": self.policy.version,
            "bundle_id": context.rule.bundle_id if context.rule else None,
            "detector_event": detection.to_dict() if detection else None,
            "injection_result": injection.to_dict() if injection else None,
            "latest_probe": probe.to_dict() if probe else None,
        }
        if extra:
            details["extra"] = dict(extra)
        return details

    def _physical_sensor_id(self, context: _Scenario) -> str | None:
        if context.injection:
            return context.injection.sensor_id
        if context.detection:
            return context.detection.sensor_id
        return None

    def _physical_fault_id(self, context: _Scenario) -> str | None:
        return context.injection.physical_fault_id if context.injection else None

    @staticmethod
    def _pre_fault_snapshot(
        injection: FaultInjectionResult | None,
    ) -> dict[str, int] | None:
        if (
            injection is None
            or injection.status != "INJECTED"
            or injection.register is None
            or injection.original_value is None
            or injection.modified_value is None
        ):
            return None
        return {
            "register": injection.register,
            "original_value": injection.original_value,
            "modified_value": injection.modified_value,
        }

    @staticmethod
    def _result_summary(result: object) -> dict[str, str]:
        if not isinstance(result, Mapping):
            return {"status": "INVALID_RESULT"}
        summary = {"status": str(result.get("status", "UNKNOWN"))[:32]}
        reason = result.get("reason")
        if isinstance(reason, str):
            summary["reason"] = reason[:256]
        return summary

    @staticmethod
    def _probe_is_after_injection(
        context: _Scenario,
        reading: SensorProbeReading,
    ) -> bool:
        if context.injection is None:
            return False
        probe_time = datetime.fromisoformat(reading.observed_at.replace("Z", "+00:00"))
        injection_time = datetime.fromisoformat(
            context.injection.occurred_at.replace("Z", "+00:00")
        )
        return probe_time >= injection_time

    def _clear_simulated_scenario(self, context: _Scenario) -> None:
        try:
            self.scenario_clear(context.scenario_id)
        except Exception as exc:
            self._event(context, "SCENARIO_CLEAR_FAILED", {
                "error_type": type(exc).__name__,
                "error": str(exc)[:300],
            })

    def _transition(
        self,
        context: _Scenario,
        new_state: str,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        old_state = context.state
        context.state = new_state
        self._event(context, "FSM_STATE", {
            "incident_id": context.incident_id,
            "scenario_id": context.scenario_id,
            "from": old_state,
            "to": new_state,
            **(dict(details) if details else {}),
        })

    def _event(
        self,
        context: _Scenario,
        event_type: str,
        details: Mapping[str, Any],
    ) -> None:
        self._emit(event_type, {
            "incident_id": context.incident_id,
            "scenario_id": context.scenario_id,
            **dict(details),
        })

    def _emit(self, event_type: str, details: dict[str, Any]) -> None:
        try:
            self.event_sink(event_type, details)
        except Exception as exc:
            self.sink_errors.append({
                "event_type": event_type,
                "error_type": type(exc).__name__,
            })
