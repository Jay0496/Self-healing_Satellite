"""MQTT runtime wiring for the deterministic edge FSM.

The runtime joins the already-authenticated sensor-fault result, edge detector
events, independent read-only probe, signed bundle staging receiver, durable
flight event buffer, and fixed-path recovery executor. MQTT callbacks carry
validated data only; candidate source is never received or executed directly.
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from flight.fsm.bundle_installer import BundleInstallError, BundleInstaller, VerifiedBundle
from flight.fsm.engine import FSMEngine
from flight.fsm.incidents import persist_fsm_incident
from flight.fsm.policy import FSMPolicy
from flight.fsm.recovery_runner import FixedPathRecoveryExecutor
from flight.fsm.staging_receiver import StagingReceiver
from flight.status import DEFAULT_BUNDLE_ROOT
from flight.storage.buffer import TelemetryBuffer
from flight.telemetry.pi_reader import PiSensorReader, build_pi_sensor_probe
from shared.audit import AuditLog
from shared.mqtt_protocol import (
    FAULT_DETECTION_TOPIC,
    HARDWARE_FAULT_RESULT_TOPIC,
    SCENARIO_CLEAR_TOPIC,
)
from shared.protocol import (
    INCIDENT_EVENTS,
    FaultDetectionEvent,
    FaultInjectionResult,
)

DEFAULT_RUNTIME_DB = Path("/var/lib/self-healing-satellite/flight.sqlite3")
DEFAULT_STAGING_ROOT = Path("/var/lib/self-healing-satellite/staging")
DEFAULT_BASE_POLICY = Path("/etc/self-healing-satellite/base_fsm.json")
DEFAULT_VERIFY_KEY = Path("/etc/self-healing-satellite/recovery_verify.pem")


class EdgeFSMRuntime:
    """Thread-safe runtime adapter around :class:`FSMEngine`."""

    def __init__(
        self,
        engine: FSMEngine,
        probe,
        buffer: TelemetryBuffer,
        audit: AuditLog,
        installer: BundleInstaller,
    ) -> None:
        self.engine = engine
        self.probe = probe
        self.buffer = buffer
        self.audit = audit
        self.installer = installer
        self._lock = threading.RLock()

    def handle_detection(self, event: FaultDetectionEvent) -> None:
        event.validate()
        with self._lock:
            self.engine.handle_detection(event)
            self.sample_active_scenarios()

    def handle_injection_result(self, result: FaultInjectionResult) -> None:
        result.validate()
        with self._lock:
            self.engine.handle_injection_result(result)
            self.sample_active_scenarios()

    def sample_active_scenarios(self) -> None:
        """Take one physical read-only probe sample for each active scenario."""
        with self._lock:
            for scenario in self.engine.active_scenarios():
                scenario_id = scenario["scenario_id"]
                sensor_id = scenario["sensor_id"]
                if not scenario_id or not sensor_id:
                    continue
                try:
                    reading = self.probe.sample(scenario_id, sensor_id)
                    self.engine.handle_probe_reading(reading)
                except Exception as exc:
                    self._record_runtime_error(
                        "PROBE_SAMPLE_ERROR",
                        scenario_id,
                        type(exc).__name__,
                    )

    def tick(self) -> None:
        with self._lock:
            self.engine.tick()
            self.sample_active_scenarios()
            self._activate_staged_bundles()

    def load_active_bundle(self) -> None:
        """Restore the verified active policy on service startup."""
        with self._lock:
            pointer = self.installer.bundle_root / "active_bundle.json"
            if not pointer.is_file() or pointer.is_symlink():
                return
            try:
                body = json.loads(pointer.read_text(encoding="utf-8"))
                verified = self.installer.load_approved_bundle(body["bundle_id"])
            except (
                OSError,
                ValueError,
                KeyError,
                TypeError,
                json.JSONDecodeError,
                BundleInstallError,
            ) as exc:
                self._record_runtime_error(
                    "ACTIVE_BUNDLE_LOAD_FAILED",
                    None,
                    type(exc).__name__,
                )
                return
            self.engine.policy = verified.policy

    def _activate_verified_bundle(self, verified: VerifiedBundle) -> None:
        with self._lock:
            matching = [
                scenario
                for scenario in self.engine.active_scenarios()
                if scenario["scenario_id"] == verified.manifest.scenario_id
                and scenario["incident_id"] == verified.manifest.incident_id
                and scenario["state"] == "WAITING_FOR_GROUND_FIX"
            ]
            # The signed bundle can become the current policy only after the
            # installer has verified it. The retry remains incident-scoped.
            self.engine.policy = verified.policy
            for scenario in matching:
                self.engine.activate_approved_rule(
                    verified.rule,
                    policy_version=verified.policy.version,
                    scenario_id=scenario["scenario_id"],
                )

    def _activate_staged_bundles(self) -> None:
        try:
            results = self.staging_receiver.scan_once()
        except Exception as exc:
            self._record_runtime_error(
                "STAGING_SCAN_FAILED",
                None,
                type(exc).__name__,
            )
            return
        for result in results:
            if result.status == "INCOMPLETE":
                continue
            if result.status == "REJECTED":
                self._record_runtime_error(
                    "STAGED_BUNDLE_REJECTED",
                    None,
                    result.reason or "UNKNOWN",
                    bundle_id=result.bundle_id,
                )
            elif result.status == "INSTALLED_CALLBACK_FAILED":
                self._record_runtime_error(
                    "BUNDLE_ACTIVATION_CALLBACK_FAILED",
                    None,
                    result.reason or "UNKNOWN",
                    bundle_id=result.bundle_id,
                )
            elif result.status == "INSTALLED":
                details = {
                    "bundle_id": result.bundle_id,
                    "fsm_version": (
                        result.verified.policy.version
                        if result.verified is not None
                        else None
                    ),
                }
                try:
                    self.buffer.event(
                        "BUNDLE_INSTALLED",
                        json.dumps(
                            details,
                            sort_keys=True,
                            separators=(",", ":"),
                        ),
                    )
                    self.audit.append("BUNDLE_INSTALLED", details)
                except Exception:
                    continue

    @property
    def staging_receiver(self) -> StagingReceiver:
        receiver = getattr(self, "_staging_receiver", None)
        if receiver is None:
            receiver = StagingReceiver(
                self.installer,
                self.installer.bundle_root.parent / "staging",
                current_policy=lambda: self.engine.policy,
                on_activated=self._activate_verified_bundle,
            )
            self._staging_receiver = receiver
        return receiver

    def _record_runtime_error(
        self,
        event_type: str,
        scenario_id: str | None,
        error_type: str,
        *,
        bundle_id: str | None = None,
    ) -> None:
        details = {
            "scenario_id": scenario_id,
            "error_type": error_type,
        }
        if bundle_id is not None:
            details["bundle_id"] = bundle_id
        try:
            self.buffer.event(
                f"FSM_{event_type}",
                json.dumps(details, sort_keys=True, separators=(",", ":")),
            )
            self.audit.append(event_type, details)
        except Exception:
            return

    def close(self) -> None:
        """Kept as a lifecycle hook for the supervised process."""
        return None


def build_runtime(
    *,
    mqtt_client: Any,
    base_policy: FSMPolicy,
    installer: BundleInstaller,
    probe=None,
    buffer: TelemetryBuffer | None = None,
    audit: AuditLog | None = None,
    staging_root: str | Path = DEFAULT_STAGING_ROOT,
    db_path: str | Path = DEFAULT_RUNTIME_DB,
) -> tuple[EdgeFSMRuntime, TelemetryBuffer, AuditLog]:
    """Create the Pi runtime with real hardware probe and verified executor."""
    selected_buffer = buffer or TelemetryBuffer(db_path)
    selected_audit = audit or AuditLog(
        db_path,
        chain_prefix="pi-fsm",
        actor="edge-fsm",
    )
    recovery_executor = FixedPathRecoveryExecutor(installer)

    def publish_clear(scenario_id: str) -> None:
        payload = json.dumps(
            {
                "scenario_id": scenario_id,
                "state": "FIX_VERIFIED",
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        result = mqtt_client.publish(
            SCENARIO_CLEAR_TOPIC,
            payload,
            qos=1,
            retain=False,
        )
        if getattr(result, "rc", 0) != 0:
            raise RuntimeError("scenario-clear publish failed")

    runtime = EdgeFSMRuntime(
        FSMEngine(
            base_policy,
            recovery_executor,
            event_sink=lambda kind, details: _persist_event(
                selected_buffer, selected_audit, kind, details
            ),
            incident_sink=lambda details: persist_fsm_incident(
                selected_buffer,
                selected_audit,
                details,
            ),
            scenario_clear=publish_clear,
        ),
        probe or build_pi_sensor_probe(PiSensorReader()),
        selected_buffer,
        selected_audit,
        installer,
    )
    runtime._staging_receiver = StagingReceiver(
        installer,
        staging_root,
        current_policy=lambda: runtime.engine.policy,
        on_activated=runtime._activate_verified_bundle,
    )
    runtime.load_active_bundle()
    return runtime, selected_buffer, selected_audit


def _persist_event(
    buffer: TelemetryBuffer,
    audit: AuditLog,
    event_type: str,
    details: dict[str, Any],
) -> None:
    event_uid = uuid.uuid4().hex
    message = json.dumps(
        details,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    state = f"FSM_{event_type}" if event_type in INCIDENT_EVENTS else event_type
    if buffer.event(state, message, event_uid=event_uid):
        audit.append(event_type, details)


def _load_public_key(path: Path):
    from cryptography.hazmat.primitives import serialization

    try:
        return serialization.load_pem_public_key(path.read_bytes())
    except (OSError, ValueError) as exc:
        raise ValueError("bundle verify key is unavailable or invalid") from exc


def _arguments(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the Pi edge FSM runtime")
    parser.add_argument("--mqtt-host", default="127.0.0.1")
    parser.add_argument("--mqtt-port", type=int, default=1883)
    parser.add_argument("--bundle-root", type=Path, default=DEFAULT_BUNDLE_ROOT)
    parser.add_argument("--staging-root", type=Path, default=DEFAULT_STAGING_ROOT)
    parser.add_argument("--verify-key", type=Path, default=DEFAULT_VERIFY_KEY)
    parser.add_argument("--base-policy", type=Path, default=DEFAULT_BASE_POLICY)
    parser.add_argument("--db", type=Path, default=DEFAULT_RUNTIME_DB)
    parser.add_argument("--probe-interval", type=float, default=0.5)
    parser.add_argument(
        "--warmup-sensor",
        choices=("ina219", "mpu6050", "bmp280"),
        default=None,
        help="Prime the read-only probe before any fault injection",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _arguments(argv)
    if not 0.1 <= args.probe_interval <= 10:
        print("[FSM] probe interval must be between 0.1 and 10 seconds", file=sys.stderr)
        return 2
    try:
        base_policy = FSMPolicy.from_json(args.base_policy.read_bytes())
        verify_key = _load_public_key(args.verify_key)
        installer = BundleInstaller(args.bundle_root, verify_key)
        import paho.mqtt.client as mqtt

        client = mqtt.Client(
            callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
            client_id=f"pi-edge-fsm-{uuid.uuid4().hex[:8]}",
        )
    except Exception as exc:
        print(f"[FSM] CONFIG_ERROR {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    runtime, buffer, audit = build_runtime(
        mqtt_client=client,
        base_policy=base_policy,
        installer=installer,
        staging_root=args.staging_root,
        db_path=args.db,
    )

    if args.warmup_sensor is not None:
        try:
            runtime.probe.sample("fsm-warmup", args.warmup_sensor)
            print(f"[FSM] Probe primed for {args.warmup_sensor}", flush=True)
        except Exception as exc:
            print(
                f"[FSM] PROBE_WARMUP_FAILED {type(exc).__name__}: {exc}",
                file=sys.stderr,
                flush=True,
            )
            return 2

    def on_connect(selected_client, _userdata, _flags, reason_code, _properties):
        if reason_code.is_failure:
            print(f"[FSM] MQTT connection failed: {reason_code}", flush=True)
            return
        selected_client.subscribe(FAULT_DETECTION_TOPIC, qos=1)
        selected_client.subscribe(HARDWARE_FAULT_RESULT_TOPIC, qos=1)
        print("[FSM] Subscribed to detector and physical-injection results", flush=True)

    def on_message(_client, _userdata, message):
        try:
            if message.topic == FAULT_DETECTION_TOPIC:
                runtime.handle_detection(
                    FaultDetectionEvent.from_json(message.payload)
                )
            elif message.topic == HARDWARE_FAULT_RESULT_TOPIC:
                runtime.handle_injection_result(
                    FaultInjectionResult.from_json(message.payload)
                )
            else:
                return
        except Exception as exc:
            print(f"[FSM] REJECTED {type(exc).__name__}", flush=True)

    client.on_connect = on_connect
    client.on_message = on_message
    try:
        client.connect(args.mqtt_host, args.mqtt_port, keepalive=30)
        client.loop_start()
        print("[FSM] Edge runtime ready", flush=True)
        while True:
            time.sleep(args.probe_interval)
            runtime.tick()
    except KeyboardInterrupt:
        print("[FSM] Stopping edge runtime", flush=True)
    except OSError as exc:
        print(f"[FSM] MQTT_RUNTIME_ERROR {type(exc).__name__}", file=sys.stderr)
        return 2
    finally:
        runtime.close()
        client.disconnect()
        client.loop_stop()
        buffer.close()
        audit.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
