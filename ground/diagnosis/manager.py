"""Ground recovery-agent orchestration with sandbox and approval gates."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from flight.fsm.policy import FSMPolicy
from ground.diagnosis.generator import (
    CandidateGenerationError,
    GeneratedCandidate,
    RecoveryCandidateGenerator,
)
from ground.diagnosis.investigator import evidence_issues
from ground.diagnosis.provider import (
    FixtureProvider,
    GeminiProvider,
    StructuredJSONProvider,
)
from ground.diagnosis.router import route_incident
from ground.diagnosis.config import GroundAgentSettings
from ground.sandbox.runner import DockerSandboxRunner, SandboxRunError
from shared.protocol import INCIDENT_EVENTS, IncidentPackage

_IMAGE_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


@dataclass(frozen=True, slots=True)
class CandidateJobResult:
    """Ground processing disposition. READY_FOR_REVIEW is not approval."""

    status: str
    incident_id: str
    bundle_id: str | None = None
    candidate_dir: Path | None = None
    reason_code: str | None = None
    sandbox_report: dict[str, Any] | None = None
    diagnosis: dict[str, Any] | None = None
    provider_mode: str | None = None
    provider_model: str | None = None


class GroundRecoveryAgent:
    """Investigate, route, generate, sandbox, and preserve a review candidate.

    This manager cannot approve, sign, transfer, or activate bundles. The
    Gemini key stays in the provider/client and is never placed in prompts,
    candidate files, or Docker inputs.
    """

    def __init__(
        self,
        settings: GroundAgentSettings,
        *,
        candidates_root: str | Path | None = None,
        provider: StructuredJSONProvider | None = None,
        sandbox_runner: DockerSandboxRunner | None = None,
    ) -> None:
        self.settings = settings
        candidate_path = Path(
            candidates_root
            if candidates_root is not None
            else Path(__file__).resolve().parent / "candidates"
        ).expanduser()
        if candidate_path.is_symlink():
            raise ValueError("candidate output root cannot be a symlink")
        self.candidates_root = candidate_path.absolute()
        if provider is not None:
            if settings.mode == "live" and provider.mode != "live":
                raise ValueError("fixture provider cannot run in live agent mode")
            if settings.mode == "fixture" and provider.mode != "fixture":
                raise ValueError("live provider cannot run in fixture agent mode")
            self.provider = provider
        elif settings.mode == "live":
            self.provider = GeminiProvider(settings)
        else:
            self.provider = FixtureProvider()
        self.generator = RecoveryCandidateGenerator(self.provider)
        self.sandbox_runner = sandbox_runner or DockerSandboxRunner()

    def close(self) -> None:
        """Close the ground-only provider client without logging its settings."""
        close = getattr(self.provider, "close", None)
        if callable(close):
            close()

    def process_incident(
        self,
        package: IncidentPackage,
        base_policy: FSMPolicy,
        *,
        audit_entries: Iterable[dict[str, Any]] = (),
    ) -> CandidateJobResult:
        """Return a review-ready artifact only after the sensor sandbox passes."""
        package.validate()
        base_policy.validate()
        routed = route_incident(package, audit_entries=audit_entries)
        diagnosis = routed["diagnosis"]
        if diagnosis.get("status") != "READY_FOR_SANDBOX":
            return CandidateJobResult(
                status="NO_CANDIDATE",
                incident_id=package.incident_id,
                reason_code=str(diagnosis.get("diagnosis", "INSUFFICIENT_EVIDENCE")),
                diagnosis=diagnosis,
            )
        if base_policy.version != package.fsm_version:
            return CandidateJobResult(
                status="BLOCKED",
                incident_id=package.incident_id,
                reason_code="ACTIVE_FSM_VERSION_MISMATCH",
                diagnosis=diagnosis,
            )

        try:
            candidate = self.generator.generate(
                package,
                base_policy,
                diagnosis,
                evidence_timeline=routed["timeline"],
                evidence_issues=evidence_issues(package),
            )
        except CandidateGenerationError as exc:
            return CandidateJobResult(
                status="GENERATION_FAILED",
                incident_id=package.incident_id,
                reason_code=exc.reason,
                diagnosis=diagnosis,
            )

        return self._sandbox_and_store(package, routed, candidate, base_policy)

    def process_queued_job(
        self,
        store,
        event_uid: str,
        base_policy: FSMPolicy,
        *,
        audit_entries: Iterable[dict[str, Any]] = (),
    ) -> CandidateJobResult:
        """Claim and process one durable unresolved-incident job."""
        job = next(
            (
                item for item in store.pending_incident_jobs(limit=100)
                if item.get("event_uid") == event_uid
            ),
            None,
        )
        if job is None or job.get("event_type") not in INCIDENT_EVENTS:
            return CandidateJobResult(
                status="JOB_NOT_PENDING",
                incident_id="unknown",
                reason_code="UNRESOLVED_INCIDENT_JOB_REQUIRED",
            )
        if not store.claim_incident_job(event_uid):
            return CandidateJobResult(
                status="JOB_ALREADY_CLAIMED",
                incident_id=job["incident_id"],
                reason_code="JOB_NOT_PENDING",
            )
        try:
            package = IncidentPackage.from_dict(job["package"])
            if (
                package.incident_id != job["incident_id"]
                or package.event_type != job["event_type"]
            ):
                raise ValueError("incident job metadata does not match stored package")
            result = self.process_incident(
                package,
                base_policy,
                audit_entries=audit_entries,
            )
            store.record_agent_run(
                event_uid=event_uid,
                incident_id=result.incident_id,
                status=result.status,
                bundle_id=result.bundle_id,
                reason_code=result.reason_code,
                sensor_id=package.sensor_id,
                physical_fault_id=package.physical_fault_id,
                provider_mode=result.provider_mode,
                provider_model=result.provider_model,
                sandbox_report=result.sandbox_report,
                candidate_path=(
                    str(result.candidate_dir)
                    if result.candidate_dir is not None
                    else None
                ),
            )
            completed = result.status in {
                "READY_FOR_REVIEW",
                "REJECTED_SANDBOX",
                "NO_CANDIDATE",
            }
            store.finish_incident_job(event_uid, success=completed)
            return result
        except Exception as exc:
            try:
                store.record_agent_run(
                    event_uid=event_uid,
                    incident_id=job["incident_id"],
                    status="WORKER_ERROR",
                    reason_code=type(exc).__name__,
                )
            except Exception:
                pass
            store.finish_incident_job(event_uid, success=False)
            raise

    def _sandbox_and_store(
        self,
        package: IncidentPackage,
        diagnosis: dict[str, Any],
        candidate: GeneratedCandidate,
        base_policy: FSMPolicy,
    ) -> CandidateJobResult:
        incident_dir = self.candidates_root / package.incident_id
        if self.candidates_root.is_symlink() or incident_dir.is_symlink():
            return CandidateJobResult(
                status="ARTIFACT_PATH_REJECTED",
                incident_id=package.incident_id,
                bundle_id=candidate.bundle_id,
                reason_code="CANDIDATE_PATH_SYMLINK",
                diagnosis=diagnosis,
            )
        incident_dir.mkdir(parents=True, exist_ok=True)
        final_dir = incident_dir / candidate.bundle_id
        if final_dir.exists() or final_dir.is_symlink():
            return CandidateJobResult(
                status="ARTIFACT_COLLISION",
                incident_id=package.incident_id,
                bundle_id=candidate.bundle_id,
                reason_code="BUNDLE_ID_ALREADY_EXISTS",
                diagnosis=diagnosis,
            )

        temporary_dir = Path(tempfile.mkdtemp(prefix=".candidate-", dir=incident_dir))
        try:
            recovery_path = (
                temporary_dir / "recovery" / package.sensor_id / "recover.py"
            )
            recovery_path.parent.mkdir(parents=True, exist_ok=True)
            recovery_path.write_bytes(candidate.source)
            rules_bytes = candidate.rules_bytes
            (temporary_dir / "fsm_rules.json").write_bytes(rules_bytes)

            try:
                report = self.sandbox_runner.run_candidate(
                    temporary_dir,
                    sensor_id=package.sensor_id,
                    physical_fault_id=package.physical_fault_id,
                    base_policy=base_policy,
                    timeout_seconds=300,
                )
                sandbox_error = None
            except SandboxRunError as exc:
                report = {
                    "status": "FAIL",
                    "sandbox_profile": package.sensor_id,
                    "recovery_sha256": candidate.recovery_sha256,
                    "fsm_rules_sha256": candidate.rules_sha256,
                    "passed": 0,
                    "failed": 1,
                    "skipped": 0,
                    "error_code": exc.reason,
                }
                sandbox_error = exc.reason

            if not isinstance(report, dict):
                raise CandidateGenerationError("SANDBOX_REPORT_INVALID")
            sandbox_passed = (
                sandbox_error is None
                and report.get("status") == "PASS"
                and report.get("sandbox_profile") == package.sensor_id
                and report.get("recovery_sha256") == candidate.recovery_sha256
                and report.get("fsm_rules_sha256") == candidate.rules_sha256
                and type(report.get("failed")) is int
                and report["failed"] == 0
                and type(report.get("skipped")) is int
                and report["skipped"] == 0
                and type(report.get("passed")) is int
                and report["passed"] > 0
                and isinstance(report.get("image_digest"), str)
                and _IMAGE_DIGEST_RE.fullmatch(report["image_digest"])
            )
            status = "READY_FOR_REVIEW" if sandbox_passed else "REJECTED_SANDBOX"
            reason_code = (
                sandbox_error
                or (None if sandbox_passed else "SANDBOX_TESTS_FAILED")
            )
            metadata = {
                "status": status,
                "approval_status": (
                    "PENDING_OPERATOR_REVIEW" if sandbox_passed else "NOT_ELIGIBLE"
                ),
                "incident_id": package.incident_id,
                "scenario_id": package.scenario_id,
                "bundle_id": candidate.bundle_id,
                "sensor_id": package.sensor_id,
                "physical_fault_id": package.physical_fault_id,
                "base_fsm_version": base_policy.version,
                "fsm_version": candidate.target_fsm_version,
                "provider_mode": candidate.provider_mode,
                "provider_model": candidate.provider_model,
                "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "rationale": candidate.rationale,
                "evidence_issues": list(evidence_issues(package)),
            }
            incident_bytes = json.dumps(
                package.to_dict(),
                allow_nan=False,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
            diagnosis_bytes = json.dumps(
                diagnosis,
                allow_nan=False,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
            if len(incident_bytes) > 1_000_000 or len(diagnosis_bytes) > 2_000_000:
                raise CandidateGenerationError("REVIEW_EVIDENCE_TOO_LARGE")
            metadata["incident_evidence_sha256"] = hashlib.sha256(incident_bytes).hexdigest()
            metadata["diagnosis_sha256"] = hashlib.sha256(diagnosis_bytes).hexdigest()
            report_bytes = json.dumps(
                report,
                allow_nan=False,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
            if len(report_bytes) > 64_000:
                raise CandidateGenerationError("SANDBOX_REPORT_TOO_LARGE")
            (temporary_dir / "test_report.json").write_bytes(report_bytes)
            (temporary_dir / "candidate.json").write_text(
                json.dumps(
                    metadata,
                    allow_nan=False,
                    separators=(",", ":"),
                    sort_keys=True,
                ),
                encoding="utf-8",
            )
            (temporary_dir / "incident.json").write_bytes(incident_bytes)
            (temporary_dir / "diagnosis.json").write_bytes(diagnosis_bytes)
            os.replace(temporary_dir, final_dir)
        except Exception:
            if temporary_dir.exists():
                shutil.rmtree(temporary_dir)
            raise

        return CandidateJobResult(
            status=status,
            incident_id=package.incident_id,
            bundle_id=candidate.bundle_id,
            candidate_dir=final_dir,
            reason_code=reason_code,
            sandbox_report=report,
            diagnosis=diagnosis,
            provider_mode=candidate.provider_mode,
            provider_model=candidate.provider_model,
        )
