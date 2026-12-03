"""Human-gated approval, signing, and packaging for sandbox-passing candidates."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import re
import shutil
import tarfile
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from flight.fsm.policy import FSMPolicy
from shared.protocol import (
    INCIDENT_EVENTS,
    IncidentPackage,
    RecoveryBundleManifest,
    SUPPORTED_PHYSICAL_FAULTS,
)
from shared.security.recovery_source import (
    MAX_RECOVERY_SOURCE_BYTES,
    validate_recovery_source,
)
from shared.security.signing import sign_document

MAX_BUNDLE_BYTES = 200_000_000
MAX_REPORT_BYTES = 64_000
_IMAGE_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_APPROVER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._@+-]{0,127}$")


class BundleApprovalError(RuntimeError):
    """A candidate is ineligible, review was declined, or signing failed."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class ApprovalAudit(Protocol):
    def append(self, event_type: str, details: dict[str, Any]) -> Any:
        """Append one tamper-evident operator decision."""


@dataclass(frozen=True, slots=True)
class PreparedBundle:
    incident_id: str
    scenario_id: str
    bundle_id: str
    sensor_id: str
    physical_fault_id: str
    base_fsm_version: str
    fsm_version: str
    recovery_version: str
    recovery_entrypoint: str
    source: bytes
    rules_bytes: bytes
    report_bytes: bytes
    incident_bytes: bytes
    diagnosis_bytes: bytes
    incident_package: IncidentPackage
    diagnosis: dict[str, Any]
    package_bytes: bytes
    package_sha256: str
    test_report_sha256: str
    image_digest: str
    created_at: str
    rationale: str

    @property
    def incident_evidence_sha256(self) -> str:
        return hashlib.sha256(self.incident_bytes).hexdigest()

    @property
    def diagnosis_sha256(self) -> str:
        return hashlib.sha256(self.diagnosis_bytes).hexdigest()

    @property
    def review_summary(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "scenario_id": self.scenario_id,
            "bundle_id": self.bundle_id,
            "sensor_id": self.sensor_id,
            "physical_fault_id": self.physical_fault_id,
            "base_fsm_version": self.base_fsm_version,
            "fsm_version": self.fsm_version,
            "recovery_entrypoint": self.recovery_entrypoint,
            "package_sha256": self.package_sha256,
            "test_report_sha256": self.test_report_sha256,
            "recovery_sha256": hashlib.sha256(self.source).hexdigest(),
            "incident_evidence_sha256": self.incident_evidence_sha256,
            "diagnosis_sha256": self.diagnosis_sha256,
            "image_digest": self.image_digest,
        }


@dataclass(frozen=True, slots=True)
class ApprovedBundle:
    status: str
    incident_id: str
    bundle_id: str
    directory: Path | None
    signed_manifest: dict[str, Any] | None
    audit_entry_uid: str | None = None


class BundleApprovalService:
    """Prepare exact bytes, ask for human confirmation, then sign and persist."""

    def __init__(
        self,
        *,
        candidates_root: str | Path,
        output_root: str | Path,
        signing_key: Ed25519PrivateKey,
        audit: ApprovalAudit,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not isinstance(signing_key, Ed25519PrivateKey):
            raise TypeError("signing_key must be an Ed25519 private key")
        if not callable(getattr(audit, "append", None)):
            raise TypeError("audit must implement append(event_type, details)")
        self.candidates_root = Path(candidates_root).expanduser().absolute()
        self.output_root = Path(output_root).expanduser().absolute()
        self.signing_key = signing_key
        self.audit = audit
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def prepare_candidate(self, candidate_dir: str | Path) -> PreparedBundle:
        root = Path(candidate_dir).expanduser().absolute()
        if root.is_symlink() or self.candidates_root.is_symlink():
            raise BundleApprovalError("CANDIDATE_PATH_SYMLINK")
        trusted_root = self.candidates_root.resolve()
        resolved_root = root.resolve()
        if trusted_root not in resolved_root.parents or not resolved_root.is_dir():
            raise BundleApprovalError("CANDIDATE_OUTSIDE_APPROVED_ROOT")

        metadata = self._read_json(
            resolved_root / "candidate.json",
            32_000,
            candidate_root=resolved_root,
        )
        report_bytes = self._read_file(
            resolved_root / "test_report.json",
            MAX_REPORT_BYTES,
            "SANDBOX_REPORT_MISSING",
            candidate_root=resolved_root,
        )
        incident_bytes = self._read_file(
            resolved_root / "incident.json",
            1_000_000,
            "INCIDENT_EVIDENCE_MISSING",
            candidate_root=resolved_root,
        )
        diagnosis_bytes = self._read_file(
            resolved_root / "diagnosis.json",
            2_000_000,
            "DIAGNOSIS_EVIDENCE_MISSING",
            candidate_root=resolved_root,
        )
        rules_bytes = self._read_file(
            resolved_root / "fsm_rules.json",
            1_000_000,
            "FSM_RULES_MISSING",
            candidate_root=resolved_root,
        )
        sensor_id = metadata.get("sensor_id")
        fault_id = metadata.get("physical_fault_id")
        if (
            not isinstance(sensor_id, str)
            or sensor_id not in SUPPORTED_PHYSICAL_FAULTS
            or not isinstance(fault_id, str)
            or fault_id not in SUPPORTED_PHYSICAL_FAULTS[sensor_id]
        ):
            raise BundleApprovalError("CANDIDATE_TARGET_MISSING")
        entrypoint = PurePosixPath("recovery") / sensor_id / "recover.py"
        source_path = resolved_root.joinpath(*entrypoint.parts)
        source = self._read_file(
            source_path,
            MAX_RECOVERY_SOURCE_BYTES,
            "RECOVERY_SOURCE_MISSING",
            candidate_root=resolved_root,
        )
        if (
            metadata.get("status") != "READY_FOR_REVIEW"
            or metadata.get("approval_status") != "PENDING_OPERATOR_REVIEW"
        ):
            raise BundleApprovalError("CANDIDATE_NOT_REVIEWABLE")

        try:
            policy = FSMPolicy.from_json(rules_bytes)
            report = self._strict_json_loads(report_bytes)
            incident_package = IncidentPackage.from_dict(
                self._strict_json_loads(incident_bytes)
            )
            diagnosis = self._strict_json_loads(diagnosis_bytes)
        except (ValueError, TypeError, RecursionError) as exc:
            raise BundleApprovalError("CANDIDATE_METADATA_INVALID") from exc
        if (
            policy.version != metadata.get("fsm_version")
            or policy.find_rule(sensor_id, fault_id) is None
            or policy.find_rule(sensor_id, fault_id).bundle_id != metadata.get("bundle_id")
            or policy.find_rule(sensor_id, fault_id).recovery_entrypoint != entrypoint.as_posix()
        ):
            raise BundleApprovalError("CANDIDATE_RULE_MISMATCH")
        if (
            incident_package.incident_id != metadata.get("incident_id")
            or incident_package.scenario_id != metadata.get("scenario_id")
            or incident_package.event_type not in INCIDENT_EVENTS
            or incident_package.sensor_id != sensor_id
            or incident_package.physical_fault_id != fault_id
            or not isinstance(diagnosis, dict)
            or diagnosis.get("incident_id") != incident_package.incident_id
            or diagnosis.get("scenario_id") != incident_package.scenario_id
            or diagnosis.get("sensor_id") != sensor_id
            or diagnosis.get("expert_profile") != sensor_id
            or diagnosis.get("deployment_permitted") is not False
            or not isinstance(diagnosis.get("diagnosis"), dict)
            or diagnosis["diagnosis"].get("status") != "READY_FOR_SANDBOX"
            or diagnosis["diagnosis"].get("physical_fault_id") != fault_id
        ):
            raise BundleApprovalError("REVIEW_EVIDENCE_MISMATCH")
        if (
            hashlib.sha256(incident_bytes).hexdigest()
            != metadata.get("incident_evidence_sha256")
            or hashlib.sha256(diagnosis_bytes).hexdigest()
            != metadata.get("diagnosis_sha256")
        ):
            raise BundleApprovalError("REVIEW_EVIDENCE_HASH_MISMATCH")
        try:
            validate_recovery_source(source, maximum_bytes=MAX_RECOVERY_SOURCE_BYTES)
        except ValueError as exc:
            raise BundleApprovalError("RECOVERY_SOURCE_REJECTED") from exc

        recovery_digest = hashlib.sha256(source).hexdigest()
        rules_digest = hashlib.sha256(rules_bytes).hexdigest()
        report_digest = hashlib.sha256(report_bytes).hexdigest()
        if (
            not isinstance(report, dict)
            or report.get("status") != "PASS"
            or report.get("sandbox_profile") != sensor_id
            or report.get("recovery_sha256") != recovery_digest
            or report.get("fsm_rules_sha256") != rules_digest
            or type(report.get("passed")) is not int
            or report["passed"] < 1
            or type(report.get("failed")) is not int
            or report["failed"] != 0
            or type(report.get("skipped")) is not int
            or report["skipped"] != 0
            or not isinstance(report.get("image_digest"), str)
            or not _IMAGE_DIGEST_RE.fullmatch(report["image_digest"])
            or hashlib.sha256(report_bytes).hexdigest() != report_digest
        ):
            raise BundleApprovalError("SANDBOX_REPORT_INVALID")

        required_metadata = (
            "incident_id", "scenario_id", "bundle_id", "base_fsm_version",
            "fsm_version", "created_at",
        )
        if any(not isinstance(metadata.get(field), str) for field in required_metadata):
            raise BundleApprovalError("CANDIDATE_METADATA_INVALID")
        if (
            not isinstance(metadata.get("rationale"), str)
            or not metadata["rationale"]
            or len(metadata["rationale"]) > 1_000
        ):
            raise BundleApprovalError("CANDIDATE_RATIONALE_INVALID")

        files = {
            "fsm_rules.json": rules_bytes,
            "test_report.json": report_bytes,
            entrypoint.as_posix(): source,
        }
        package_bytes = self._build_archive(files)
        if not 1 <= len(package_bytes) <= MAX_BUNDLE_BYTES:
            raise BundleApprovalError("PACKAGE_SIZE_INVALID")
        return PreparedBundle(
            incident_id=metadata["incident_id"],
            scenario_id=metadata["scenario_id"],
            bundle_id=metadata["bundle_id"],
            sensor_id=sensor_id,
            physical_fault_id=fault_id,
            base_fsm_version=metadata["base_fsm_version"],
            fsm_version=metadata["fsm_version"],
            recovery_version=f"recovery-{recovery_digest[:12]}",
            recovery_entrypoint=entrypoint.as_posix(),
            source=source,
            rules_bytes=rules_bytes,
            report_bytes=report_bytes,
            incident_bytes=incident_bytes,
            diagnosis_bytes=diagnosis_bytes,
            incident_package=incident_package,
            diagnosis=diagnosis,
            package_bytes=package_bytes,
            package_sha256=hashlib.sha256(package_bytes).hexdigest(),
            test_report_sha256=report_digest,
            image_digest=report["image_digest"],
            created_at=metadata["created_at"],
            rationale=metadata["rationale"],
        )

    def approve_prepared(
        self,
        prepared: PreparedBundle,
        *,
        approved_by: str,
        confirm: Callable[[PreparedBundle], bool],
    ) -> ApprovedBundle:
        self._validate_prepared(prepared)
        if not isinstance(approved_by, str) or not _APPROVER_RE.fullmatch(approved_by.strip()):
            raise BundleApprovalError("APPROVER_ID_INVALID")
        if not callable(confirm):
            raise BundleApprovalError("EXPLICIT_HUMAN_CONFIRMATION_REQUIRED")
        incident_dir = self.output_root / prepared.incident_id
        final_dir = incident_dir / prepared.bundle_id
        if self.output_root.is_symlink() or incident_dir.is_symlink():
            raise BundleApprovalError("OUTPUT_PATH_SYMLINK")
        if final_dir.exists() or final_dir.is_symlink():
            raise BundleApprovalError("APPROVED_BUNDLE_ALREADY_EXISTS")
        if not confirm(prepared):
            self.audit.append("RECOVERY_BUNDLE_REJECTED", {
                **prepared.review_summary,
                "approved_by": approved_by.strip(),
                "decision": "REJECTED",
            })
            return ApprovedBundle(
                status="REJECTED",
                incident_id=prepared.incident_id,
                bundle_id=prepared.bundle_id,
                directory=None,
                signed_manifest=None,
            )

        now = self.clock()
        if now.tzinfo is None:
            raise BundleApprovalError("APPROVAL_CLOCK_MUST_BE_TIMEZONE_AWARE")
        approved_at = now.astimezone(timezone.utc).isoformat(timespec="seconds")
        manifest = self._manifest(
            prepared,
            approved_by=approved_by.strip(),
            approved_at=approved_at,
        )
        try:
            manifest_body = manifest.to_dict()
            signed_manifest = sign_document(manifest_body, self.signing_key)
            manifest_bytes = json.dumps(
                signed_manifest,
                allow_nan=False,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise BundleApprovalError("MANIFEST_SIGNING_FAILED") from exc

        audit_entry = self.audit.append("RECOVERY_BUNDLE_APPROVED", {
            **prepared.review_summary,
            "approved_by": approved_by.strip(),
            "approved_at": approved_at,
            "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
            "decision": "APPROVED",
        })

        incident_dir.mkdir(parents=True, exist_ok=True)
        temporary_dir = Path(tempfile.mkdtemp(prefix=".approved-", dir=incident_dir))
        try:
            (temporary_dir / "bundle.tar.gz").write_bytes(prepared.package_bytes)
            (temporary_dir / "manifest.json").write_bytes(manifest_bytes)
            os.replace(temporary_dir, final_dir)
        except Exception:
            if temporary_dir.exists():
                shutil.rmtree(temporary_dir)
            raise
        audit_entry_uid = (
            audit_entry.get("entry_uid")
            if isinstance(audit_entry, dict)
            else None
        )
        return ApprovedBundle(
            status="APPROVED_SIGNED",
            incident_id=prepared.incident_id,
            bundle_id=prepared.bundle_id,
            directory=final_dir,
            signed_manifest=signed_manifest,
            audit_entry_uid=audit_entry_uid,
        )

    def approve_candidate(
        self,
        candidate_dir: str | Path,
        *,
        approved_by: str,
        confirm: Callable[[PreparedBundle], bool],
    ) -> ApprovedBundle:
        prepared = self.prepare_candidate(candidate_dir)
        return self.approve_prepared(
            prepared,
            approved_by=approved_by,
            confirm=confirm,
        )

    @staticmethod
    def _read_json(
        path: Path,
        maximum_bytes: int,
        *,
        candidate_root: Path,
    ) -> dict[str, Any]:
        data = BundleApprovalService._read_file(
            path,
            maximum_bytes,
            "CANDIDATE_JSON_MISSING",
            candidate_root=candidate_root,
        )
        try:
            value = BundleApprovalService._strict_json_loads(data)
        except (ValueError, RecursionError) as exc:
            raise BundleApprovalError("CANDIDATE_JSON_INVALID") from exc
        if not isinstance(value, dict):
            raise BundleApprovalError("CANDIDATE_JSON_INVALID")
        return value

    @staticmethod
    def _read_file(
        path: Path,
        maximum_bytes: int,
        reason: str,
        *,
        candidate_root: Path,
    ) -> bytes:
        try:
            relative = path.relative_to(candidate_root)
            current = candidate_root
            for component in relative.parts:
                current = current / component
                if current.is_symlink():
                    raise BundleApprovalError("CANDIDATE_FILE_SYMLINK")
            resolved = current.resolve(strict=True)
            if candidate_root not in resolved.parents:
                raise BundleApprovalError("CANDIDATE_FILE_OUTSIDE_ROOT")
            if not resolved.is_file() or resolved.stat().st_size > maximum_bytes:
                raise BundleApprovalError("CANDIDATE_FILE_SIZE_INVALID")
            return resolved.read_bytes()
        except OSError as exc:
            raise BundleApprovalError(reason) from exc

    @staticmethod
    def _strict_json_loads(data: bytes) -> Any:
        def reject_constant(_value: str):
            raise ValueError("non-finite JSON number")
        return json.loads(data, parse_constant=reject_constant)

    def _validate_prepared(self, prepared: PreparedBundle) -> None:
        if not isinstance(prepared, PreparedBundle):
            raise BundleApprovalError("PREPARED_BUNDLE_INVALID")
        for field in (
            "incident_id", "scenario_id", "bundle_id", "sensor_id",
            "physical_fault_id", "base_fsm_version", "fsm_version",
            "recovery_version", "recovery_entrypoint", "created_at",
            "rationale", "image_digest",
        ):
            if not isinstance(getattr(prepared, field), str):
                raise BundleApprovalError("PREPARED_BUNDLE_INVALID")
        if not all(
            isinstance(getattr(prepared, field), bytes)
            for field in (
                "source", "rules_bytes", "report_bytes", "incident_bytes",
                "diagnosis_bytes", "package_bytes",
            )
        ):
            raise BundleApprovalError("PREPARED_BUNDLE_INVALID")
        try:
            validate_recovery_source(prepared.source)
            policy = FSMPolicy.from_json(prepared.rules_bytes)
            report = self._strict_json_loads(prepared.report_bytes)
            incident = IncidentPackage.from_dict(
                self._strict_json_loads(prepared.incident_bytes)
            )
            diagnosis = self._strict_json_loads(prepared.diagnosis_bytes)
        except (ValueError, TypeError, RecursionError) as exc:
            raise BundleApprovalError("PREPARED_BUNDLE_INVALID") from exc
        rule = policy.find_rule(prepared.sensor_id, prepared.physical_fault_id)
        source_hash = hashlib.sha256(prepared.source).hexdigest()
        rules_hash = hashlib.sha256(prepared.rules_bytes).hexdigest()
        report_hash = hashlib.sha256(prepared.report_bytes).hexdigest()
        files = {
            "fsm_rules.json": prepared.rules_bytes,
            "test_report.json": prepared.report_bytes,
            prepared.recovery_entrypoint: prepared.source,
        }
        expected_package = self._build_archive(files)
        if (
            rule is None
            or rule.bundle_id != prepared.bundle_id
            or rule.recovery_entrypoint != prepared.recovery_entrypoint
            or policy.version != prepared.fsm_version
            or prepared.base_fsm_version == prepared.fsm_version
            or not isinstance(report, dict)
            or report.get("status") != "PASS"
            or report.get("sandbox_profile") != prepared.sensor_id
            or not isinstance(report.get("image_digest"), str)
            or not _IMAGE_DIGEST_RE.fullmatch(report["image_digest"])
            or report.get("image_digest") != prepared.image_digest
            or type(report.get("passed")) is not int
            or report["passed"] < 1
            or type(report.get("failed")) is not int
            or report["failed"] != 0
            or type(report.get("skipped")) is not int
            or report["skipped"] != 0
            or not isinstance(prepared.image_digest, str)
            or not _IMAGE_DIGEST_RE.fullmatch(prepared.image_digest)
            or report.get("recovery_sha256") != source_hash
            or report.get("fsm_rules_sha256") != rules_hash
            or hashlib.sha256(expected_package).hexdigest() != prepared.package_sha256
            or expected_package != prepared.package_bytes
            or hashlib.sha256(prepared.package_bytes).hexdigest() != prepared.package_sha256
            or report_hash != prepared.test_report_sha256
            or incident != prepared.incident_package
            or not isinstance(diagnosis, dict)
            or diagnosis != prepared.diagnosis
            or incident.incident_id != prepared.incident_id
            or incident.scenario_id != prepared.scenario_id
            or incident.sensor_id != prepared.sensor_id
            or incident.physical_fault_id != prepared.physical_fault_id
            or incident.event_type not in INCIDENT_EVENTS
            or diagnosis.get("incident_id") != prepared.incident_id
            or diagnosis.get("scenario_id") != prepared.scenario_id
            or diagnosis.get("sensor_id") != prepared.sensor_id
            or diagnosis.get("expert_profile") != prepared.sensor_id
            or diagnosis.get("deployment_permitted") is not False
            or not isinstance(diagnosis.get("diagnosis"), dict)
            or diagnosis["diagnosis"].get("status") != "READY_FOR_SANDBOX"
            or diagnosis["diagnosis"].get("physical_fault_id")
            != prepared.physical_fault_id
        ):
            raise BundleApprovalError("PREPARED_BUNDLE_CONTENT_MISMATCH")
        try:
            self._manifest(
                prepared,
                approved_by="pending-review",
                approved_at=prepared.created_at,
            ).validate()
        except (ValueError, TypeError) as exc:
            raise BundleApprovalError("PREPARED_BUNDLE_METADATA_INVALID") from exc

    @staticmethod
    def _manifest(
        prepared: PreparedBundle,
        *,
        approved_by: str,
        approved_at: str,
    ) -> RecoveryBundleManifest:
        return RecoveryBundleManifest(
            bundle_id=prepared.bundle_id,
            incident_id=prepared.incident_id,
            scenario_id=prepared.scenario_id,
            sensor_id=prepared.sensor_id,
            physical_fault_id=prepared.physical_fault_id,
            base_fsm_version=prepared.base_fsm_version,
            fsm_version=prepared.fsm_version,
            recovery_version=prepared.recovery_version,
            package_sha256=prepared.package_sha256,
            package_size=len(prepared.package_bytes),
            test_report_sha256=prepared.test_report_sha256,
            sandbox_profile=prepared.sensor_id,
            recovery_entrypoint=prepared.recovery_entrypoint,
            created_at=prepared.created_at,
            approved_by=approved_by,
            approved_at=approved_at,
        )

    @staticmethod
    def _build_archive(files: dict[str, bytes]) -> bytes:
        output = io.BytesIO()
        with gzip.GzipFile(fileobj=output, mode="wb", mtime=0, filename="") as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
                for name in sorted(files):
                    path = PurePosixPath(name)
                    if path.is_absolute() or ".." in path.parts or path.as_posix() != name:
                        raise BundleApprovalError("ARCHIVE_PATH_REJECTED")
                    content = files[name]
                    info = tarfile.TarInfo(name)
                    info.size = len(content)
                    info.mode = 0o644
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.mtime = 0
                    archive.addfile(info, io.BytesIO(content))
        return output.getvalue()
