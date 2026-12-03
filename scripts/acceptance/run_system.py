"""End-to-end simulated acceptance run for the edge FSM + ground agent.

This exercises real production components with mock hardware:

    detector/injector/probe fixtures
      -> FSM NO_SOLUTION
      -> durable ground store + queued diagnosis job
      -> fixture Gemini author + fixture sensor sandbox
      -> human-gated signer (isolated test signer)
      -> file-only staging copy (SCP substitute)
      -> signed bundle verification/activation
      -> same-incident retry at the fixed recovery path
      -> independent healthy probes -> FIX_VERIFIED -> scenario clear

No Docker daemon, model key, network, or physical sensor is required. The
auto-approval here is a recorded *test signer* and is only allowed in this
isolated mock-hardware mode, matching the acceptance plan.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from flight.fsm.bundle_installer import BundleInstaller
from flight.fsm.engine import FSMEngine
from flight.fsm.incidents import build_incident_event
from flight.fsm.policy import FSMPolicy
from flight.fsm.recovery_runner import FixedPathRecoveryExecutor
from flight.telemetry.pi_reader import default_sensor_policies
from ground.approvals.bundle_approval import BundleApprovalService
from ground.diagnosis.config import GroundAgentSettings
from ground.diagnosis.manager import GroundRecoveryAgent
from ground.diagnosis.provider import FixtureProvider
from ground.diagnosis.sensor_experts import SENSOR_EXPERTS
from ground.ingestion.receiver import GroundStore
from shared.protocol import (
    FaultDetectionEvent,
    FaultInjectionResult,
    SensorProbeReading,
    TelemetryRecord,
    scenario_id_for_fault,
)

MODEL_SIGNAL = {
    "ina219": "Battery_Voltage",
    "mpu6050": "X_Coarse_Spin",
    "bmp280": "Battery_Temp",
}
TEST_SIGNER = "acceptance-test-signer"
TEST_IMAGE_DIGEST = "sha256:" + "a" * 64


class FixtureSandbox:
    """Deterministic stand-in for the Docker sensor sandbox in mock mode."""

    def run_candidate(
        self,
        candidate_dir: str | Path,
        *,
        sensor_id: str,
        physical_fault_id: str,
        base_policy: FSMPolicy,
        timeout_seconds: int = 300,
    ) -> dict[str, Any]:
        root = Path(candidate_dir)
        source = (root / "recovery" / sensor_id / "recover.py").read_bytes()
        rules = (root / "fsm_rules.json").read_bytes()
        FSMPolicy.from_json(rules)
        return {
            "status": "PASS",
            "sandbox_profile": sensor_id,
            "image_digest": TEST_IMAGE_DIGEST,
            "recovery_sha256": hashlib.sha256(source).hexdigest(),
            "fsm_rules_sha256": hashlib.sha256(rules).hexdigest(),
            "passed": 4,
            "failed": 0,
            "skipped": 0,
        }


class AuditRecorder:
    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []

    def append(self, event_type: str, details: dict[str, Any]) -> dict[str, Any]:
        entry = {"entry_uid": f"audit-{len(self.entries) + 1}", "event_type": event_type}
        self.entries.append({**entry, "details": dict(details)})
        return entry


class LazyExecutor:
    """Delegate only once the signed bundle has been installed and activated."""

    def __init__(self) -> None:
        self.inner: FixedPathRecoveryExecutor | None = None

    def execute(self, rule, context, *, timeout_seconds):
        if self.inner is None:
            raise RuntimeError("no verified recovery executor is active")
        return self.inner.execute(rule, context, timeout_seconds=timeout_seconds)


def _iso(base: datetime, seconds: int) -> str:
    return (base + timedelta(seconds=seconds)).isoformat(timespec="milliseconds")


def _probe(sensor_id: str, scenario_id: str, *, faulted: bool, sequence: int, at: str):
    policy = default_sensor_policies()[sensor_id]
    values = {}
    units = {}
    for signal, bounds in policy.signal_ranges.items():
        values[signal] = bounds.minimum - 1.0 if faulted else (bounds.minimum + bounds.maximum) / 2.0
        units[signal] = bounds.unit
    return SensorProbeReading(
        scenario_id=scenario_id,
        sensor_id=sensor_id,
        observed_at=at,
        status="FAULTED" if faulted else "HEALTHY",
        values=values,
        units=units,
        sample_sequence=sequence,
    )


def run_acceptance(
    *,
    sensor_id: str = "ina219",
    physical_fault_id: str = "power_down",
    output_dir: str | Path | None = None,
    keep_workspace: bool = False,
) -> dict[str, Any]:
    if sensor_id not in SENSOR_EXPERTS:
        raise ValueError(f"unsupported sensor: {sensor_id}")
    profile = SENSOR_EXPERTS[sensor_id]
    if physical_fault_id not in profile.supported_faults:
        raise ValueError(f"unsupported fault for {sensor_id}: {physical_fault_id}")

    started = time.monotonic()
    run_id = f"acc-{uuid.uuid4().hex[:10]}"
    signal = MODEL_SIGNAL[sensor_id]
    scenario_id = scenario_id_for_fault(run_id, signal, physical_fault_id)
    base = datetime.now(timezone.utc).replace(microsecond=0)
    fixture_path = (
        Path(__file__).resolve().parents[2]
        / "ground"
        / "sandbox"
        / "sensors"
        / sensor_id
        / "fixtures"
        / f"{physical_fault_id}.json"
    )
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    if (
        fixture.get("sensor_id") != sensor_id
        or fixture.get("physical_fault_id") != physical_fault_id
    ):
        raise ValueError("canonical sandbox fixture does not match the selected target")
    register = fixture["register"]
    original_value = fixture["original_value"]
    modified_value = fixture["faulted_value"]
    output_root = Path(
        output_dir or Path(__file__).resolve().parents[2] / "ground" / "diagnosis" / "acceptance"
    ).expanduser()
    output_root.mkdir(parents=True, exist_ok=True)
    workspace = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=output_root))

    store = GroundStore(workspace / "ground.db")
    candidates_root = workspace / "candidates"
    approved_root = workspace / "approved"
    staging_root = workspace / "staging"
    staging_root.mkdir(parents=True)
    edge_root = workspace / "edge"
    audit = AuditRecorder()
    events: list[dict[str, Any]] = []
    cleared: list[str] = []
    incident_event: dict[str, Any] | None = None
    job_uid: str | None = None
    candidate_result = None
    approved = None
    verified = None
    executor_result: dict[str, Any] | None = None

    def event_sink(kind: str, details: dict[str, Any]) -> None:
        events.append({"kind": kind, "details": details})

    def incident_sink(details: dict[str, Any]) -> None:
        nonlocal incident_event, job_uid
        if incident_event is not None:
            raise RuntimeError("acceptance expects exactly one NO_SOLUTION incident")
        incident_event = build_incident_event(
            details,
            telemetry_records=[telemetry],
            created_at=_iso(base, 2),
        )
        store.ingest_events([incident_event])
        job_uid = incident_event["event_uid"]

    telemetry = TelemetryRecord(
        run_id=run_id,
        sample_id=f"sample-{run_id}",
        sequence=0,
        sensor_id=sensor_id,
        signal=signal,
        value=0.0,
        unit="unknown",
        measurement_time=_iso(base, 0),
        publish_time=_iso(base, 0),
        source="acceptance-simulator",
        transform_id=f"fault_{physical_fault_id}_v1|acceptance",
        provenance="fault_injected",
    )
    detection = FaultDetectionEvent(
        event_id=f"det-{run_id}",
        run_id=run_id,
        event_type="ANOMALY_DETECTED",
        observed_at=_iso(base, 0),
        signal=signal,
        sensor_id=sensor_id,
        subsystem="acceptance",
        anomaly_score=0.97,
        threshold=0.5,
        channel_residual=4.2,
        evidence_sample_ids=(telemetry.sample_id,),
        scenario_id=scenario_id,
    )
    injection = FaultInjectionResult(
        command_id=f"cmd-{run_id}",
        sensor_id=sensor_id,
        physical_fault_id=physical_fault_id,
        status="INJECTED",
        occurred_at=_iso(base, 1),
        scenario_id=scenario_id,
        register=register,
        original_value=original_value,
        modified_value=modified_value,
    )

    base_policy = FSMPolicy(version="fsm-base")
    lazy = LazyExecutor()
    engine = FSMEngine(
        base_policy,
        lazy,
        event_sink=event_sink,
        incident_sink=incident_sink,
        scenario_clear=cleared.append,
    )

    engine.handle_detection(detection)
    engine.handle_injection_result(injection)
    engine.handle_probe_reading(
        _probe(sensor_id, scenario_id, faulted=True, sequence=1, at=_iso(base, 2))
    )
    if engine.state_for(scenario_id) != "WAITING_FOR_GROUND_FIX":
        raise AssertionError("FSM did not request a ground fix")
    if incident_event is None or job_uid is None:
        raise AssertionError("NO_SOLUTION was not persisted as a ground job")

    agent = GroundRecoveryAgent(
        GroundAgentSettings(mode="fixture"),
        candidates_root=candidates_root,
        provider=FixtureProvider(),
        sandbox_runner=FixtureSandbox(),
    )
    candidate_result = agent.process_queued_job(store, job_uid, base_policy)
    if candidate_result.status != "READY_FOR_REVIEW" or candidate_result.candidate_dir is None:
        raise AssertionError(f"ground agent did not produce a review candidate: {candidate_result.status}")

    signing_key = Ed25519PrivateKey.generate()
    approval_service = BundleApprovalService(
        candidates_root=candidates_root,
        output_root=approved_root,
        signing_key=signing_key,
        audit=audit,
    )
    prepared = approval_service.prepare_candidate(candidate_result.candidate_dir)
    approved = approval_service.approve_prepared(
        prepared,
        approved_by=TEST_SIGNER,
        confirm=lambda review: review.package_sha256 == prepared.package_sha256,
    )
    if approved.status != "APPROVED_SIGNED" or approved.directory is None:
        raise AssertionError("test signer did not produce a signed bundle")

    # File-only transfer: copy exactly the archive and sidecar manifest.
    staged_archive = staging_root / f"{approved.bundle_id}.tar.gz"
    staged_manifest = staging_root / f"{approved.bundle_id}.manifest.json"
    shutil.copy2(approved.directory / "bundle.tar.gz", staged_archive)
    shutil.copy2(approved.directory / "manifest.json", staged_manifest)
    signed_manifest = json.loads(staged_manifest.read_text(encoding="utf-8"))

    installer = BundleInstaller(edge_root, signing_key.public_key())
    verified = installer.install(
        staged_archive,
        signed_manifest,
        base_policy,
        expected_incident_id=candidate_result.incident_id,
    )
    lazy.inner = FixedPathRecoveryExecutor(
        installer,
        adapter_mode="mock",
        mock_registers={injection.register: injection.modified_value},
    )
    engine.activate_approved_rule(
        verified.rule,
        policy_version=verified.policy.version,
        scenario_id=scenario_id,
    )
    engine.handle_probe_reading(
        _probe(sensor_id, scenario_id, faulted=True, sequence=2, at=_iso(base, 3))
    )
    for offset, sequence in enumerate((3, 4, 5), start=4):
        engine.handle_probe_reading(
            _probe(sensor_id, scenario_id, faulted=False, sequence=sequence, at=_iso(base, offset))
        )

    fix_verified = [item for item in events if item["kind"] == "FIX_VERIFIED"]
    if engine.state_for(scenario_id) != "MONITORING" or not fix_verified:
        raise AssertionError("FSM did not verify the generated recovery")
    if cleared != [scenario_id]:
        raise AssertionError("simulated telemetry was not cleared exactly once after FIX_VERIFIED")

    recovery_event = next(
        (item for item in events if item["kind"] == "RECOVERY_CODE_COMPLETED"),
        None,
    )
    if recovery_event is None:
        raise AssertionError("fixed-path executor did not complete")
    executor_result = recovery_event["details"].get("result")

    report = {
        "status": "PASS",
        "mode": "simulated-mock-hardware",
        "run_id": run_id,
        "scenario_id": scenario_id,
        "incident_id": candidate_result.incident_id,
        "sensor_id": sensor_id,
        "physical_fault_id": physical_fault_id,
        "test_signer": TEST_SIGNER,
        "bundle": {
            "bundle_id": verified.manifest.bundle_id,
            "package_sha256": verified.manifest.package_sha256,
            "fsm_version": verified.policy.version,
            "recovery_sha256": verified.recovery_sha256,
            "sandbox_image_digest": TEST_IMAGE_DIGEST,
        },
        "candidate_status": candidate_result.status,
        "approval_status": approved.status,
        "audit_entries": [entry["event_type"] for entry in audit.entries],
        "ground_job_uid": job_uid,
        "recovery_executor_result": executor_result,
        "fsm_events": [item["kind"] for item in events],
        "fix_verified_probe": fix_verified[0]["details"]["probe"],
        "scenario_cleared": cleared,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "workspace": str(workspace) if keep_workspace else None,
    }
    report_path = output_root / f"{run_id}.json"
    report_path.write_text(
        json.dumps(report, allow_nan=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    store.db.close()
    agent.close()
    if not keep_workspace:
        shutil.rmtree(workspace, ignore_errors=True)
    report["report_path"] = str(report_path)
    return report


def _arguments(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the offline edge-FSM + ground-agent acceptance pipeline"
    )
    parser.add_argument("--sensor", default="ina219", choices=sorted(SENSOR_EXPERTS))
    parser.add_argument("--fault", default="power_down")
    parser.add_argument("--output-dir", type=Path, default=None)
    parser.add_argument("--keep-workspace", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _arguments(argv)
    try:
        report = run_acceptance(
            sensor_id=args.sensor,
            physical_fault_id=args.fault,
            output_dir=args.output_dir,
            keep_workspace=args.keep_workspace,
        )
    except Exception as exc:
        print(
            f"[ACCEPTANCE] FAIL {type(exc).__name__}: {exc}",
            file=sys.stderr,
            flush=True,
        )
        return 1
    print(
        "[ACCEPTANCE] PASS "
        f"scenario={report['scenario_id']} bundle={report['bundle']['bundle_id']} "
        f"fsm={report['bundle']['fsm_version']} events={len(report['fsm_events'])} "
        f"elapsed={report['elapsed_seconds']}s",
        flush=True,
    )
    print(f"[ACCEPTANCE] report={report['report_path']}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
