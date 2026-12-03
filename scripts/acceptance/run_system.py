"""End-to-end acceptance run for the edge FSM + ground agent.

Simulated mode exercises real production components with mock hardware:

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

``--all-faults`` runs every one of the 12 injector fault fixtures through the
same pipeline. ``--sandbox docker`` selects the real disposable sensor images;
the default fixture sandbox keeps the command usable without Docker.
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
from typing import Any, Mapping

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from flight.fault_injection.injector import FAULTS
from flight.fsm.bundle_installer import BundleInstaller
from flight.fsm.engine import FSMEngine
from flight.fsm.incidents import build_incident_event
from flight.fsm.policy import FSMPolicy
from flight.fsm.recovery_runner import FixedPathRecoveryExecutor
from flight.status import git_commit, software_version
from flight.telemetry.pi_reader import default_sensor_policies
from flight.telemetry.sensor_probe import SensorProbe
from ground.approvals.bundle_approval import BundleApprovalService
from ground.diagnosis.config import (
    GroundAgentSettings,
    GroundConfigurationError,
    load_ground_settings,
)
from ground.diagnosis.manager import GroundRecoveryAgent
from ground.diagnosis.provider import FixtureProvider
from ground.diagnosis.sensor_experts import SENSOR_EXPERTS
from ground.ingestion.receiver import GroundStore
from shared.audit import AuditLog
from shared.protocol import (
    FaultDetectionEvent,
    FaultInjectionResult,
    INCIDENT_EVENTS,
    SensorProbeReading,
    TelemetryRecord,
    scenario_id_for_fault,
)
from scripts.acceptance.readiness import (
    ReadinessCheck,
    build_readiness_checks,
    check_ground_configuration,
    require_ready,
)
from scripts.acceptance.reporting import (
    check_dicts,
    phase,
    write_acceptance_json,
    write_junit_xml,
)

MODEL_SIGNAL = {
    "ina219": "Battery_Voltage",
    "mpu6050": "X_Coarse_Spin",
    "bmp280": "Battery_Temp",
}
TEST_SIGNER = "acceptance-test-signer"
TEST_IMAGE_DIGEST = "sha256:" + "a" * 64
REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUTPUT_ROOT = REPO_ROOT / "ground" / "diagnosis" / "acceptance"
MAX_ACCEPTANCE_SECONDS = 180.0


class AcceptanceDeadlineExceeded(RuntimeError):
    """The bounded acceptance/presentation window elapsed."""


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


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _probe(sensor_id: str, scenario_id: str, *, faulted: bool, sequence: int, at: str):
    policy = default_sensor_policies()[sensor_id]
    values = {}
    units = {}
    for signal, bounds in policy.signal_ranges.items():
        values[signal] = (
            bounds.minimum - 1.0
            if faulted
            else (bounds.minimum + bounds.maximum) / 2.0
        )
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


def _simulated_status(sensor_id: str) -> dict[str, Any]:
    policy = default_sensor_policies()[sensor_id]
    values = {
        signal: (bounds.minimum + bounds.maximum) / 2.0
        for signal, bounds in policy.signal_ranges.items()
    }
    units = {signal: bounds.unit for signal, bounds in policy.signal_ranges.items()}
    probe = SensorProbeReading(
        scenario_id="acceptance-preflight",
        sensor_id=sensor_id,
        observed_at=_utc_now(),
        status="HEALTHY",
        values=values,
        units=units,
        sample_sequence=1,
    ).to_dict()
    return {
        "schema_version": 1,
        "role": "pi",
        "generated_at": _utc_now(),
        "software_version": software_version(REPO_ROOT),
        "git_commit": git_commit(REPO_ROOT),
        "sensor_id": sensor_id,
        "probe": probe,
        "probe_samples": [probe],
        "probe_healthy": True,
        "active_bundle": None,
        "active_faults": [],
        "injector": {"armed": False, "test_profile": False},
        "tailnet": {"host_configured": False, "host": None},
        "broker": None,
    }


def _safe_status(status: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(status, Mapping):
        return None
    allowed = (
        "schema_version",
        "role",
        "generated_at",
        "software_version",
        "git_commit",
        "sensor_id",
        "probe",
        "probe_healthy",
        "active_bundle",
        "active_faults",
        "injector",
        "tailnet",
        "broker",
    )
    return {name: status.get(name) for name in allowed if name in status}


def _read_fixture(sensor_id: str, physical_fault_id: str) -> dict[str, Any]:
    fixture_path = (
        REPO_ROOT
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
    return fixture


def _copy_transfer(
    approved: Any, staging_root: Path
) -> dict[str, Any]:
    """File-only local stand-in for SCP: copy exactly archive + manifest."""
    staged_archive = staging_root / f"{approved.bundle_id}.tar.gz"
    staged_manifest = staging_root / f"{approved.bundle_id}.manifest.json"
    shutil.copy2(approved.directory / "bundle.tar.gz", staged_archive)
    shutil.copy2(approved.directory / "manifest.json", staged_manifest)
    return {
        "archive": staged_archive,
        "manifest": staged_manifest,
        "signed_manifest": json.loads(staged_manifest.read_text(encoding="utf-8")),
        "bytes_transferred": staged_archive.stat().st_size + staged_manifest.stat().st_size,
    }


def _sandbox_runner(name: str):
    if name == "fixture":
        return FixtureSandbox()
    if name == "docker":
        from ground.sandbox.runner import DockerSandboxRunner

        return DockerSandboxRunner()
    raise ValueError("sandbox must be 'fixture' or 'docker'")


def _sandbox_image_available(name: str, sensor_id: str) -> bool:
    """Report whether the selected sandbox can actually run, without pulling."""
    if name == "fixture":
        return True
    try:
        from ground.sandbox.runner import DockerSandboxRunner

        DockerSandboxRunner()._inspect_image(f"g29-sandbox-{sensor_id}:py312-v1")
        return True
    except Exception:
        return False


def _write_reports(
    report: Mapping[str, Any],
    *,
    output_root: Path,
    report_path: str | Path | None,
    junit_path: str | Path | None,
    run_id: str,
) -> tuple[Path, Path]:
    json_path = Path(report_path) if report_path is not None else output_root / f"{run_id}.json"
    xml_path = (
        Path(junit_path)
        if junit_path is not None
        else output_root / f"{run_id}.xml"
    )
    final = dict(report)
    write_acceptance_json(final, json_path)
    write_junit_xml(final, xml_path)
    # Stable names are what the presentation and Grafana branch consume, while
    # the run-specific names preserve per-run history.
    stable_json = output_root / "acceptance.json"
    stable_xml = output_root / "acceptance.xml"
    if json_path.resolve() != stable_json.resolve():
        write_acceptance_json(final, stable_json)
    if xml_path.resolve() != stable_xml.resolve():
        write_junit_xml(final, stable_xml)
    return json_path, xml_path


def run_acceptance(
    *,
    sensor_id: str = "ina219",
    physical_fault_id: str = "power_down",
    output_dir: str | Path | None = None,
    keep_workspace: bool = False,
    mode: str = "simulated",
    status: Mapping[str, Any] | None = None,
    expected_commit: str | None = None,
    deadline_seconds: float = MAX_ACCEPTANCE_SECONDS,
    report_path: str | Path | None = None,
    junit_path: str | Path | None = None,
    sandbox: str = "fixture",
    sandbox_runner: Any | None = None,
    ground_mode: str = "fixture",
    ground_settings: GroundAgentSettings | None = None,
    injection_result: FaultInjectionResult | None = None,
    sensor_probe: SensorProbe | None = None,
) -> dict[str, Any]:
    if sensor_id not in SENSOR_EXPERTS:
        raise ValueError(f"unsupported sensor: {sensor_id}")
    profile = SENSOR_EXPERTS[sensor_id]
    if physical_fault_id not in profile.supported_faults:
        raise ValueError(f"unsupported fault for {sensor_id}: {physical_fault_id}")
    if mode not in {"simulated", "hil"}:
        raise ValueError("mode must be 'simulated' or 'hil'")
    if ground_mode not in {"fixture", "live"}:
        raise ValueError("ground_mode must be 'fixture' or 'live'")
    if (
        isinstance(deadline_seconds, bool)
        or not isinstance(deadline_seconds, (int, float))
        or not 0.1 <= float(deadline_seconds) <= MAX_ACCEPTANCE_SECONDS
    ):
        raise ValueError(f"deadline_seconds must be in [0.1, {MAX_ACCEPTANCE_SECONDS}]")
    settings = ground_settings or GroundAgentSettings(mode=ground_mode)
    if settings.mode != ground_mode:
        raise ValueError("ground_settings.mode must match ground_mode")

    started_monotonic = time.monotonic()
    deadline = started_monotonic + float(deadline_seconds)
    started_at = _utc_now()
    run_id = f"acc-{uuid.uuid4().hex[:10]}"
    signal = MODEL_SIGNAL[sensor_id]
    scenario_id = scenario_id_for_fault(run_id, signal, physical_fault_id)
    base = datetime.now(timezone.utc).replace(microsecond=0)
    fixture = _read_fixture(sensor_id, physical_fault_id)
    register = fixture["register"]
    original_value = fixture["original_value"]
    modified_value = fixture["faulted_value"]
    output_root = Path(output_dir or DEFAULT_OUTPUT_ROOT).expanduser()
    output_root.mkdir(parents=True, exist_ok=True)
    workspace = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=output_root))
    phases: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []

    def require_time(stage: str) -> None:
        if time.monotonic() >= deadline:
            raise AcceptanceDeadlineExceeded(f"acceptance deadline reached during {stage}")

    def mark(name: str, state: str, started: float, detail: str = "") -> None:
        phases.append(
            phase(
                name,
                state,
                elapsed_seconds=time.monotonic() - started,
                detail=detail,
            )
        )

    preflight_started = time.monotonic()
    effective_status = (
        _safe_status(status)
        if status is not None
        else _simulated_status(sensor_id)
        if mode == "simulated"
        else None
    )
    readiness = build_readiness_checks(
        effective_status,
        sensor_id=sensor_id,
        physical_fault_id=physical_fault_id,
        expected_commit=expected_commit,
        expected_software_version=software_version(REPO_ROOT),
        require_test_profile=mode == "hil",
        require_injector_armed=mode == "hil",
        require_no_active_faults=mode == "hil",
        forbid_active_bundle=mode == "hil",
        require_tailnet=mode == "hil",
        require_broker=mode == "hil",
    )
    if expected_commit is not None:
        readiness = (
            *readiness,
            ReadinessCheck(
                "host_commit",
                git_commit(REPO_ROOT) == expected_commit,
                "host checkout must match the reviewed commit",
            ),
        )
    ground_checks = check_ground_configuration(
        mode=settings.mode,
        model=settings.model,
        api_key_present=bool(settings.api_key),
        sandbox_image_ready=_sandbox_image_available(sandbox, sensor_id),
        audit_chain_ok=True,
    )
    all_checks = (*readiness, *ground_checks)
    checks = check_dicts(all_checks)
    try:
        require_ready(all_checks)
    except Exception:
        mark("readiness", "FAIL", preflight_started, "preflight blocked the run")
        failure = {
            "status": "FAIL",
            "mode": mode,
            "ground_mode": settings.mode,
            "run_id": run_id,
            "started_at": started_at,
            "finished_at": _utc_now(),
            "scenario_id": scenario_id,
            "sensor_id": sensor_id,
            "physical_fault_id": physical_fault_id,
            "checks": checks,
            "phases": phases,
            "disposition": "READINESS_FAILED",
            "host_commit": git_commit(REPO_ROOT),
            "host_software_version": software_version(REPO_ROOT),
            "pi_status": effective_status,
            "bundle_before": (
                effective_status.get("active_bundle") if effective_status else None
            ),
            "bundle_after": None,
            "audit_entries": [],
            "ground_job_uid": None,
            "queue_ack": {"ground_job_uid": None, "pending_after": None},
            "fsm_events": [],
            "scenario_cleared": [],
            "timings": {"readiness": phases[0]["elapsed_seconds"]},
            "elapsed_seconds": round(time.monotonic() - started_monotonic, 3),
        }
        saved_json, saved_xml = _write_reports(
            failure,
            output_root=output_root,
            report_path=report_path,
            junit_path=junit_path,
            run_id=run_id,
        )
        failure["report_path"] = str(saved_json)
        failure["junit_path"] = str(saved_xml)
        shutil.rmtree(workspace, ignore_errors=True)
        raise
    mark("readiness", "PASS", preflight_started, "all pre-injection checks passed")
    require_time("scenario setup")
    if mode == "hil":
        # A status snapshot is not a live edge-control channel. Until the Pi
        # FSM runtime and ground-to-edge orchestration adapter are available,
        # do not substitute local mock injection/probes or execute recovery
        # code against whichever machine invoked this command.
        mark(
            "hil_runtime",
            "FAIL",
            time.monotonic(),
            "live Pi FSM/control adapter is not configured",
        )
        failure = {
            "status": "FAIL",
            "mode": "hil",
            "ground_mode": settings.mode,
            "run_id": run_id,
            "started_at": started_at,
            "finished_at": _utc_now(),
            "scenario_id": scenario_id,
            "sensor_id": sensor_id,
            "physical_fault_id": physical_fault_id,
            "checks": checks,
            "phases": phases,
            "disposition": "HIL_RUNTIME_UNAVAILABLE",
            "failure": (
                "HIL execution requires a live Pi FSM/control adapter; "
                "no physical fault was requested"
            ),
            "host_commit": git_commit(REPO_ROOT),
            "host_software_version": software_version(REPO_ROOT),
            "pi_status": effective_status,
            "bundle_before": effective_status.get("active_bundle"),
            "bundle_after": None,
            "audit_entries": [],
            "audit_verification": {
                "ok": None,
                "reason": "HIL runtime was not started",
            },
            "ground_job_uid": None,
            "queue_ack": {"ground_job_uid": None, "pending_after": None},
            "fsm_events": [],
            "scenario_cleared": [],
            "timings": {item["name"]: item["elapsed_seconds"] for item in phases},
            "elapsed_seconds": round(time.monotonic() - started_monotonic, 3),
        }
        saved_json, saved_xml = _write_reports(
            failure,
            output_root=output_root,
            report_path=report_path,
            junit_path=junit_path,
            run_id=run_id,
        )
        failure["report_path"] = str(saved_json)
        failure["junit_path"] = str(saved_xml)
        shutil.rmtree(workspace, ignore_errors=True)
        raise RuntimeError(failure["failure"])

    store = GroundStore(workspace / "ground.db")
    candidates_root = workspace / "candidates"
    approved_root = workspace / "approved"
    staging_root = workspace / "staging"
    staging_root.mkdir(parents=True)
    edge_root = workspace / "edge"
    audit = AuditLog(
        workspace / "audit.db",
        chain_prefix="ground-acceptance",
        actor="ground-acceptance",
    )
    events: list[dict[str, Any]] = []
    cleared: list[str] = []
    incident_event: dict[str, Any] | None = None
    job_uid: str | None = None
    candidate_result = None
    approved = None
    verified = None
    executor_result: dict[str, Any] | None = None
    agent = None
    report: dict[str, Any] | None = None
    current_phase = "scenario"
    current_phase_started = time.monotonic()

    def event_sink(kind: str, details: dict[str, Any]) -> None:
        events.append({"kind": kind, "details": details})
        state = f"FSM_{kind}" if kind in INCIDENT_EVENTS else kind
        store.ingest_events([{
            "event_uid": f"acc-{run_id}-{len(events)}",
            "event_time": details.get("observed_at") or _utc_now(),
            "state": state,
            "message": json.dumps(
                details,
                allow_nan=False,
                separators=(",", ":"),
                sort_keys=True,
            ),
        }])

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
    store.ingest([telemetry.to_dict()])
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
    injection = injection_result or FaultInjectionResult(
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

    try:
        engine.handle_detection(detection)
        engine.handle_injection_result(injection)
        before_probe = (
            sensor_probe.sample(scenario_id, sensor_id)
            if sensor_probe is not None
            else _probe(sensor_id, scenario_id, faulted=True, sequence=1, at=_iso(base, 2))
        )
        engine.handle_probe_reading(before_probe)
        if engine.state_for(scenario_id) != "WAITING_FOR_GROUND_FIX":
            raise AssertionError("FSM did not request a ground fix")
        if incident_event is None or job_uid is None:
            raise AssertionError("NO_SOLUTION was not persisted as a ground job")
        mark("fsm_no_solution", "PASS", current_phase_started)
        require_time("ground generation")

        current_phase, current_phase_started = "ground_generation", time.monotonic()
        agent = GroundRecoveryAgent(
            settings,
            candidates_root=candidates_root,
            provider=(
                FixtureProvider()
                if settings.mode == "fixture"
                else None
            ),
            sandbox_runner=sandbox_runner or _sandbox_runner(sandbox),
        )
        candidate_result = agent.process_queued_job(store, job_uid, base_policy)
        if (
            candidate_result.status != "READY_FOR_REVIEW"
            or candidate_result.candidate_dir is None
        ):
            raise AssertionError(
                "ground agent did not produce a review candidate: "
                f"{candidate_result.status}: {candidate_result.reason_code}"
            )
        mark("ground_generation", "PASS", current_phase_started)
        require_time("approval and signing")

        current_phase, current_phase_started = "approval_signing", time.monotonic()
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
        store.record_bundle_approval(
            bundle_id=prepared.bundle_id,
            incident_id=prepared.incident_id,
            scenario_id=prepared.scenario_id,
            sensor_id=prepared.sensor_id,
            physical_fault_id=prepared.physical_fault_id,
            base_fsm_version=prepared.base_fsm_version,
            fsm_version=prepared.fsm_version,
            recovery_sha256=hashlib.sha256(prepared.source).hexdigest(),
            package_sha256=prepared.package_sha256,
            approval_status=approved.status,
            approved_by=TEST_SIGNER,
            approved_at=(approved.signed_manifest or {}).get("approved_at"),
        )
        mark("approval_signing", "PASS", current_phase_started)
        require_time("transfer")

        current_phase, current_phase_started = "transfer", time.monotonic()
        transferred = _copy_transfer(approved, staging_root)
        store.record_bundle_transfer(
            bundle_id=prepared.bundle_id,
            incident_id=prepared.incident_id,
            scenario_id=prepared.scenario_id,
            sensor_id=prepared.sensor_id,
            physical_fault_id=prepared.physical_fault_id,
            base_fsm_version=prepared.base_fsm_version,
            fsm_version=prepared.fsm_version,
            package_sha256=prepared.package_sha256,
            tailscale_host="local-acceptance-staging",
            remote_archive=str(transferred["archive"]),
        )
        mark("transfer", "PASS", current_phase_started)
        require_time("installation")

        current_phase, current_phase_started = "install_activation", time.monotonic()
        installer = BundleInstaller(edge_root, signing_key.public_key())
        verified = installer.install(
            transferred["archive"],
            transferred["signed_manifest"],
            base_policy,
            expected_incident_id=candidate_result.incident_id,
        )
        lazy.inner = FixedPathRecoveryExecutor(
            installer,
            adapter_mode="mock" if mode == "simulated" else "hardware",
            mock_registers=(
                {injection.register: injection.modified_value}
                if mode == "simulated"
                else None
            ),
        )
        engine.activate_approved_rule(
            verified.rule,
            policy_version=verified.policy.version,
            scenario_id=scenario_id,
        )
        if not store.record_bundle_activation(
            bundle_id=verified.manifest.bundle_id,
            activation_status="ACTIVE",
            activated_at=_utc_now(),
            activation_target=str(edge_root),
        ):
            raise AssertionError("activation was not recorded in the ground lifecycle store")
        mark("install_activation", "PASS", current_phase_started)
        require_time("retry")

        current_phase, current_phase_started = "retry", time.monotonic()
        retry_probe = (
            sensor_probe.sample(scenario_id, sensor_id)
            if sensor_probe is not None
            else _probe(sensor_id, scenario_id, faulted=True, sequence=2, at=_iso(base, 3))
        )
        engine.handle_probe_reading(retry_probe)
        mark("retry", "PASS", current_phase_started)
        require_time("probe verification")

        current_phase, current_phase_started = "probe_verification", time.monotonic()
        if sensor_probe is not None:
            for sequence in (3, 4, 5):
                engine.handle_probe_reading(sensor_probe.sample(scenario_id, sensor_id))
        else:
            for offset, sequence in enumerate((3, 4, 5), start=4):
                engine.handle_probe_reading(
                    _probe(
                        sensor_id,
                        scenario_id,
                        faulted=False,
                        sequence=sequence,
                        at=_iso(base, offset),
                    )
                )
        fix_verified = [item for item in events if item["kind"] == "FIX_VERIFIED"]
        if engine.state_for(scenario_id) != "MONITORING" or not fix_verified:
            raise AssertionError("FSM did not verify the generated recovery")
        if cleared != [scenario_id]:
            raise AssertionError(
                "simulated telemetry was not cleared exactly once after FIX_VERIFIED"
            )
        if not store.record_bundle_retry(
            bundle_id=verified.manifest.bundle_id,
            retry_status="FIX_VERIFIED",
        ):
            raise AssertionError("retry outcome was not recorded in the ground lifecycle store")
        mark("probe_verification", "PASS", current_phase_started)
        require_time("report")

        recovery_event = next(
            (item for item in events if item["kind"] == "RECOVERY_CODE_COMPLETED"),
            None,
        )
        if recovery_event is None:
            raise AssertionError("fixed-path executor did not complete")
        executor_result = recovery_event["details"].get("result")

        bundle_after = {
            "bundle_id": verified.manifest.bundle_id,
            "incident_id": verified.manifest.incident_id,
            "scenario_id": verified.manifest.scenario_id,
            "sensor_id": verified.manifest.sensor_id,
            "physical_fault_id": verified.manifest.physical_fault_id,
            "fsm_version": verified.policy.version,
            "package_sha256": verified.manifest.package_sha256,
            "recovery_sha256": verified.recovery_sha256,
        }
        report = {
            "status": "PASS",
            "mode": f"{mode}-mock-hardware" if mode == "simulated" else mode,
            "ground_mode": settings.mode,
            "run_id": run_id,
            "started_at": started_at,
            "finished_at": _utc_now(),
            "scenario_id": scenario_id,
            "incident_id": candidate_result.incident_id,
            "sensor_id": sensor_id,
            "physical_fault_id": physical_fault_id,
            "test_signer": TEST_SIGNER,
            "disposition": "FIX_VERIFIED",
            "host_commit": git_commit(REPO_ROOT),
            "host_software_version": software_version(REPO_ROOT),
            "pi_status": effective_status,
            "checks": checks,
            "phases": phases,
            "bundle_before": effective_status.get("active_bundle") if effective_status else None,
            "bundle_after": bundle_after,
            "bundle": {
                "bundle_id": verified.manifest.bundle_id,
                "package_sha256": verified.manifest.package_sha256,
                "fsm_version": verified.policy.version,
                "recovery_sha256": verified.recovery_sha256,
                "sandbox_image_digest": (
                    TEST_IMAGE_DIGEST
                    if sandbox == "fixture"
                    else candidate_result.sandbox_report.get("image_digest")
                    if candidate_result.sandbox_report
                    else None
                ),
            },
            "candidate_status": candidate_result.status,
            "sandbox_status": (
                candidate_result.sandbox_report.get("status")
                if candidate_result.sandbox_report
                else None
            ),
            "sandbox_report": candidate_result.sandbox_report,
            "approval_status": approved.status,
            "audit_entries": [entry["event_type"] for entry in audit.entries()],
            "audit_verification": audit.verify(),
            "ground_job_uid": job_uid,
            "queue_ack": {
                "ground_job_uid": job_uid,
                "pending_after": store.count_pending_incident_jobs(),
            },
            "recovery_executor_result": executor_result,
            "fsm_events": [item["kind"] for item in events],
            "sensor_probe_before": effective_status.get("probe") if effective_status else None,
            "sensor_probe_after": fix_verified[0]["details"]["probe"],
            "fix_verified_probe": fix_verified[0]["details"]["probe"],
            "scenario_cleared": cleared,
            "timings": {
                item["name"]: item["elapsed_seconds"] for item in phases
            },
            "elapsed_seconds": round(time.monotonic() - started_monotonic, 3),
            "workspace": str(workspace) if keep_workspace else None,
        }
    except Exception as exc:
        mark(
            current_phase,
            "FAIL",
            current_phase_started,
            f"{type(exc).__name__}: {exc}"[:300],
        )
        report = {
            "status": "FAIL",
            "mode": f"{mode}-mock-hardware" if mode == "simulated" else mode,
            "ground_mode": settings.mode,
            "run_id": run_id,
            "started_at": started_at,
            "finished_at": _utc_now(),
            "scenario_id": scenario_id,
            "sensor_id": sensor_id,
            "physical_fault_id": physical_fault_id,
            "test_signer": TEST_SIGNER,
            "disposition": "SAFE_STOP" if cleared == [] else "CLEAR_CONFLICT",
            "failure": f"{type(exc).__name__}: {exc}"[:500],
            "host_commit": git_commit(REPO_ROOT),
            "host_software_version": software_version(REPO_ROOT),
            "pi_status": effective_status,
            "checks": checks,
            "phases": phases,
            "bundle_before": effective_status.get("active_bundle") if effective_status else None,
            "bundle_after": None,
            "audit_entries": [entry["event_type"] for entry in audit.entries()],
            "audit_verification": audit.verify(),
            "ground_job_uid": job_uid,
            "queue_ack": {
                "ground_job_uid": job_uid,
                "pending_after": store.count_pending_incident_jobs(),
            },
            "fsm_events": [item["kind"] for item in events],
            "scenario_cleared": cleared,
            "timings": {
                item["name"]: item["elapsed_seconds"] for item in phases
            },
            "elapsed_seconds": round(time.monotonic() - started_monotonic, 3),
            "workspace": str(workspace) if keep_workspace else None,
        }
        saved_json, saved_xml = _write_reports(
            report,
            output_root=output_root,
            report_path=report_path,
            junit_path=junit_path,
            run_id=run_id,
        )
        report["report_path"] = str(saved_json)
        report["junit_path"] = str(saved_xml)
        if agent is not None:
            agent.close()
        store.db.close()
        audit.close()
        shutil.rmtree(workspace, ignore_errors=True)
        raise

    saved_json, saved_xml = _write_reports(
        report,
        output_root=output_root,
        report_path=report_path,
        junit_path=junit_path,
        run_id=run_id,
    )
    report["report_path"] = str(saved_json)
    report["junit_path"] = str(saved_xml)
    store.db.close()
    if agent is not None:
        agent.close()
    audit.close()
    if not keep_workspace:
        shutil.rmtree(workspace, ignore_errors=True)
    return report


def run_fault_matrix(
    *,
    output_dir: str | Path | None = None,
    sandbox: str = "fixture",
    keep_workspace: bool = False,
    deadline_seconds: float = MAX_ACCEPTANCE_SECONDS,
    ground_mode: str = "fixture",
) -> dict[str, Any]:
    """Run every injector fault fixture through the full acceptance pipeline."""
    output_root = Path(output_dir or DEFAULT_OUTPUT_ROOT).expanduser()
    output_root.mkdir(parents=True, exist_ok=True)
    matrix_id = f"matrix-{uuid.uuid4().hex[:10]}"
    started = time.monotonic()
    rows = []
    for sensor_id in sorted(FAULTS):
        for physical_fault_id in sorted(FAULTS[sensor_id]):
            row: dict[str, Any] = {
                "sensor_id": sensor_id,
                "physical_fault_id": physical_fault_id,
            }
            try:
                report = run_acceptance(
                    sensor_id=sensor_id,
                    physical_fault_id=physical_fault_id,
                    output_dir=output_root,
                    keep_workspace=keep_workspace,
                    sandbox=sandbox,
                    ground_mode=ground_mode,
                    deadline_seconds=deadline_seconds,
                )
                row.update(
                    status=report["status"],
                    run_id=report["run_id"],
                    report_path=report["report_path"],
                    bundle_id=report["bundle"]["bundle_id"],
                    fsm_version=report["bundle"]["fsm_version"],
                    disposition=report["disposition"],
                )
            except Exception as exc:
                row.update(
                    status="FAIL",
                    error=f"{type(exc).__name__}: {exc}"[:500],
                    disposition="SAFE_STOP",
                )
            rows.append(row)
    matrix = {
        "status": "PASS" if all(row["status"] == "PASS" for row in rows) else "FAIL",
        "mode": f"fault-matrix-{sandbox}",
        "matrix_id": matrix_id,
        "started_at": _utc_now(),
        "finished_at": _utc_now(),
        "fault_count": len(rows),
        "rows": rows,
        "elapsed_seconds": round(time.monotonic() - started, 3),
    }
    matrix_path = output_root / f"{matrix_id}.json"
    write_acceptance_json(matrix, matrix_path)
    matrix["report_path"] = str(matrix_path)
    return matrix


def _load_status_file(path: str | Path) -> dict[str, Any]:
    value = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("status file must contain a JSON object")
    return value


def _arguments(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the edge-FSM + ground-agent acceptance pipeline"
    )
    parser.add_argument("--sensor", default="ina219", choices=sorted(SENSOR_EXPERTS))
    parser.add_argument("--fault", default="power_down")
    parser.add_argument("--output-dir", type=Path, default=None)
    parser.add_argument("--keep-workspace", action="store_true")
    parser.add_argument("--mode", choices=("simulated", "hil"), default="simulated")
    parser.add_argument("--status-file", type=Path, default=None)
    parser.add_argument("--expected-commit", default=None)
    parser.add_argument("--deadline-seconds", type=float, default=MAX_ACCEPTANCE_SECONDS)
    parser.add_argument("--sandbox", choices=("fixture", "docker"), default="fixture")
    parser.add_argument("--ground-mode", choices=("fixture", "live"), default="fixture")
    parser.add_argument("--report", type=Path, default=None)
    parser.add_argument("--junit-xml", type=Path, default=None)
    parser.add_argument("--all-faults", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _arguments(argv)
    if args.mode == "hil" and args.status_file is None:
        status = None
    else:
        try:
            status = _load_status_file(args.status_file) if args.status_file else None
        except (OSError, ValueError):
            # Run the normal fail-closed preflight so an unreachable Pi still
            # produces the required JSON/JUnit evidence without revealing a
            # local path or exception details.
            status = None
    settings = None
    if args.ground_mode == "live":
        try:
            loaded = load_ground_settings()
            settings = GroundAgentSettings(
                mode="live",
                model=loaded.model,
                timeout_seconds=loaded.timeout_seconds,
                api_key=loaded.api_key if loaded.mode == "live" else None,
            )
        except (GroundConfigurationError, OSError):
            # The readiness report below records the missing key/model instead
            # of printing any value from the ground host's .env.
            settings = GroundAgentSettings(mode="live")
    try:
        if args.all_faults:
            report = run_fault_matrix(
                output_dir=args.output_dir,
                sandbox=args.sandbox,
                keep_workspace=args.keep_workspace,
                deadline_seconds=args.deadline_seconds,
                ground_mode=args.ground_mode,
            )
            print(
                f"[ACCEPTANCE] {report['status']} matrix={report['matrix_id']} "
                f"faults={report['fault_count']} elapsed={report['elapsed_seconds']}s",
                flush=True,
            )
            print(f"[ACCEPTANCE] report={report['report_path']}", flush=True)
            return 0 if report["status"] == "PASS" else 1
        report = run_acceptance(
            sensor_id=args.sensor,
            physical_fault_id=args.fault,
            output_dir=args.output_dir,
            keep_workspace=args.keep_workspace,
            mode=args.mode,
            status=status,
            expected_commit=args.expected_commit,
            deadline_seconds=args.deadline_seconds,
            report_path=args.report,
            junit_path=args.junit_xml,
            sandbox=args.sandbox,
            ground_mode=args.ground_mode,
            ground_settings=settings,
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
    print(f"[ACCEPTANCE] junit={report['junit_path']}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
