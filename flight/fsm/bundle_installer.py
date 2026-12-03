"""Verify and atomically activate signed, fixed-path recovery bundles.

The installer never executes candidate code. It verifies the Ed25519-signed
manifest, archive digest, exact archive contents, approved sandbox report, and
the narrowly scoped FSM policy change before promotion.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tarfile
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from flight.fsm.policy import FSMPolicy, RecoveryRule, SUPPORTED_PHYSICAL_FAULTS
from shared.protocol import FaultContractError, RecoveryBundleManifest
from shared.security.channel import SecurityError
from shared.security.recovery_source import RecoverySourceError, validate_recovery_source
from shared.security.signing import verify_document

MAX_ARCHIVE_BYTES = 200_000_000
MAX_EXTRACTED_BYTES = 200_000_000
MAX_POLICY_BYTES = 1_000_000
MAX_TEST_REPORT_BYTES = 1_000_000
MAX_RECOVERY_SOURCE_BYTES = 256_000
_POLICY_FILE = "fsm_rules.json"
_REPORT_FILE = "test_report.json"
_MANIFEST_FILE = "manifest.json"
_ACTIVE_POINTER_FILE = "active_bundle.json"
_PREVIOUS_POINTER_FILE = "active_bundle.previous.json"
_POINTER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_POINTER_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_IMAGE_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class BundleInstallError(RuntimeError):
    """A signed bundle is invalid, incompatible, or unsafe to activate."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class VerifiedBundle:
    """Result of a successful install; candidate source remains unexecuted."""

    manifest: RecoveryBundleManifest
    signed_manifest: dict[str, Any]
    policy: FSMPolicy
    rule: RecoveryRule
    directory: Path
    recovery_sha256: str
    rules_sha256: str
    active_pointer: dict[str, Any]


class BundleInstaller:
    """Validate bundle bytes before atomic promotion under a trusted root."""

    def __init__(
        self,
        bundle_root: str | Path,
        verify_key: Ed25519PublicKey,
    ) -> None:
        if not isinstance(verify_key, Ed25519PublicKey):
            raise TypeError("verify_key must be an Ed25519 public key")
        self.bundle_root = Path(bundle_root).expanduser().resolve()
        self.verify_key = verify_key
        self._lock = threading.Lock()

    def install(
        self,
        archive_path: str | Path,
        signed_manifest: object,
        current_policy: FSMPolicy,
        *,
        expected_incident_id: str | None = None,
    ) -> VerifiedBundle:
        """Verify, stage, promote, then atomically update the active pointer.

        ``current_policy`` must be the policy currently active in the edge
        engine. If ``expected_incident_id`` is supplied, the signed package
        must target that exact still-active incident.
        """
        current_policy.validate()
        archive = Path(archive_path).expanduser()
        try:
            archive.lstat()
        except OSError as exc:
            raise BundleInstallError("MISSING_ARCHIVE", "bundle archive is unavailable") from exc
        if archive.is_symlink() or not archive.is_file():
            raise BundleInstallError("INVALID_ARCHIVE_PATH", "bundle archive must be a regular file")

        body = self._verify_signed_manifest(signed_manifest)
        manifest = self._parse_manifest(body)
        self._validate_incident_target(manifest, expected_incident_id)
        package_digest, package_size = self._hash_file(archive)
        if (
            package_digest != manifest.package_sha256
            or package_size != manifest.package_size
        ):
            raise BundleInstallError(
                "PACKAGE_HASH_MISMATCH",
                "bundle archive contents do not match the signed manifest",
            )

        files = self._read_archive(archive, manifest.sensor_id)
        candidate, rule, recovery_digest, rules_digest = self._validate_contents(
            files,
            manifest,
            current_policy,
        )

        with self._lock:
            return self._promote(
                files,
                signed_manifest,
                manifest,
                candidate,
                rule,
                recovery_digest,
                rules_digest,
                current_policy,
            )

    def rollback(self) -> dict[str, Any]:
        """Atomically restore the previous active pointer without deleting bundles."""
        self.bundle_root.mkdir(parents=True, exist_ok=True)
        active_path = self.bundle_root / _ACTIVE_POINTER_FILE
        previous_path = self.bundle_root / _PREVIOUS_POINTER_FILE
        with self._lock:
            try:
                if previous_path.is_symlink() or not previous_path.is_file():
                    raise OSError("previous pointer must be a regular file")
                previous_bytes = previous_path.read_bytes()
                previous_pointer = json.loads(previous_bytes)
            except (OSError, ValueError) as exc:
                raise BundleInstallError(
                    "NO_ROLLBACK_TARGET", "there is no valid previous bundle pointer"
                ) from exc
            self._validate_pointer(previous_pointer)
            approved_root = self.bundle_root / "approved"
            if approved_root.is_symlink():
                raise BundleInstallError(
                    "ROLLBACK_BUNDLE_MISSING", "approved bundle root cannot be a symlink"
                )
            previous_bundle_dir = approved_root / previous_pointer["bundle_id"]
            if previous_bundle_dir.is_symlink() or not previous_bundle_dir.is_dir():
                raise BundleInstallError(
                    "ROLLBACK_BUNDLE_MISSING", "previous approved bundle directory is missing"
                )
            self._verify_approved_directory(previous_bundle_dir, previous_pointer)

            if active_path.is_symlink():
                raise BundleInstallError(
                    "INVALID_ACTIVE_POINTER", "active bundle pointer must be a regular file"
                )
            current_bytes = active_path.read_bytes() if active_path.is_file() else None
            if current_bytes is not None:
                current_pointer = json.loads(current_bytes)
                self._validate_pointer(current_pointer)
                self._atomic_write(previous_path, current_bytes)
            self._atomic_write(active_path, previous_bytes)
            return previous_pointer

    def load_approved_bundle(self, bundle_id: str) -> VerifiedBundle:
        """Verify and load a retained bundle without assuming it is the active pointer."""
        if not isinstance(bundle_id, str) or not _POINTER_ID_RE.fullmatch(bundle_id):
            raise BundleInstallError("INVALID_BUNDLE_ID", "bundle ID is not a safe identifier")
        approved_root = self.bundle_root / "approved"
        directory = approved_root / bundle_id
        if approved_root.is_symlink() or directory.is_symlink() or not directory.is_dir():
            raise BundleInstallError("APPROVED_BUNDLE_MISSING", "approved bundle is unavailable")
        manifest_path = directory / _MANIFEST_FILE
        if manifest_path.is_symlink() or not manifest_path.is_file():
            raise BundleInstallError("APPROVED_MANIFEST_MISSING", "approved manifest is unavailable")
        try:
            if manifest_path.stat().st_size > 32_000:
                raise BundleInstallError("APPROVED_MANIFEST_TOO_LARGE", "approved manifest is oversized")
            manifest_bytes = manifest_path.read_bytes()
            signed_manifest = json.loads(manifest_bytes)
            body = verify_document(signed_manifest, self.verify_key)
            manifest = self._parse_manifest(body)
            if manifest.bundle_id != bundle_id:
                raise BundleInstallError("BUNDLE_ID_MISMATCH", "signed bundle ID differs from path")
            source_path = directory.joinpath(*PurePosixPath(manifest.recovery_entrypoint).parts)
            policy_path = directory / _POLICY_FILE
            report_path = directory / _REPORT_FILE
            if any(path.is_symlink() for path in (
                directory / "recovery",
                source_path.parent,
                source_path,
                policy_path,
                report_path,
            )):
                raise BundleInstallError(
                    "APPROVED_BUNDLE_TAMPERED", "approved bundle contains a symbolic link"
                )
            limits = (
                (source_path, MAX_RECOVERY_SOURCE_BYTES),
                (policy_path, MAX_POLICY_BYTES),
                (report_path, MAX_TEST_REPORT_BYTES),
            )
            if any(not path.is_file() or path.stat().st_size > maximum for path, maximum in limits):
                raise BundleInstallError(
                    "APPROVED_BUNDLE_TAMPERED", "approved bundle file is missing or oversized"
                )
            source = source_path.read_bytes()
            policy_bytes = policy_path.read_bytes()
            report_bytes = report_path.read_bytes()
            policy = FSMPolicy.from_json(policy_bytes)
        except BundleInstallError:
            raise
        except (OSError, ValueError, TypeError, SecurityError) as exc:
            raise BundleInstallError(
                "APPROVED_BUNDLE_INVALID", "approved bundle signature or files are invalid"
            ) from exc
        recovery_digest = hashlib.sha256(source).hexdigest()
        rules_digest = hashlib.sha256(policy_bytes).hexdigest()
        pointer = self._make_pointer(
            manifest,
            manifest_bytes,
            recovery_digest,
            rules_digest,
        )
        self._validate_pointer(pointer)
        self._verify_approved_directory(directory, pointer)
        rule = policy.find_rule(manifest.sensor_id, manifest.physical_fault_id)
        if (
            policy.version != manifest.fsm_version
            or rule is None
            or rule.bundle_id != manifest.bundle_id
            or rule.recovery_entrypoint != manifest.recovery_entrypoint
        ):
            raise BundleInstallError(
                "APPROVED_RULE_MISMATCH", "approved FSM rules differ from signed target metadata"
            )
        return VerifiedBundle(
            manifest=manifest,
            signed_manifest=signed_manifest,
            policy=policy,
            rule=rule,
            directory=directory,
            recovery_sha256=recovery_digest,
            rules_sha256=rules_digest,
            active_pointer=pointer,
        )

    def _verify_signed_manifest(self, document: object) -> dict[str, Any]:
        if not isinstance(document, dict):
            raise BundleInstallError("MALFORMED_MANIFEST", "signed manifest must be an object")
        try:
            return verify_document(document, self.verify_key)
        except SecurityError as exc:
            raise BundleInstallError(exc.reason, str(exc)) from exc
        except (TypeError, ValueError) as exc:
            raise BundleInstallError(
                "MALFORMED_MANIFEST", "signed manifest contains invalid JSON values"
            ) from exc

    @staticmethod
    def _parse_manifest(body: dict[str, Any]) -> RecoveryBundleManifest:
        if type(body.get("schema_version")) is not int or body["schema_version"] != 1:
            raise BundleInstallError(
                "INVALID_MANIFEST", "manifest schema_version must be integer 1"
            )
        try:
            return RecoveryBundleManifest.from_dict(body)
        except (FaultContractError, TypeError) as exc:
            raise BundleInstallError("INVALID_MANIFEST", str(exc)) from exc

    @staticmethod
    def _validate_incident_target(
        manifest: RecoveryBundleManifest,
        expected_incident_id: str | None,
    ) -> None:
        if (
            expected_incident_id is not None
            and manifest.incident_id != expected_incident_id
        ):
            raise BundleInstallError(
                "INCIDENT_MISMATCH", "signed bundle targets a different incident"
            )

    @staticmethod
    def _hash_file(path: Path) -> tuple[str, int]:
        digest = hashlib.sha256()
        size = 0
        try:
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
                    size += len(chunk)
                    if size > MAX_ARCHIVE_BYTES:
                        raise BundleInstallError(
                            "PACKAGE_TOO_LARGE", "bundle archive exceeds the size limit"
                        )
        except OSError as exc:
            raise BundleInstallError("ARCHIVE_READ_FAILED", "cannot read bundle archive") from exc
        return digest.hexdigest(), size

    @staticmethod
    def _read_archive(archive: Path, sensor_id: str) -> dict[str, bytes]:
        expected_files = {
            _POLICY_FILE,
            _REPORT_FILE,
            f"recovery/{sensor_id}/recover.py",
        }
        expected_directories = {"recovery", f"recovery/{sensor_id}"}
        extracted: dict[str, bytes] = {}
        seen: set[str] = set()
        total_size = 0
        try:
            with tarfile.open(archive, mode="r:gz") as bundle:
                for member in bundle:
                    name = member.name
                    if not isinstance(name, str) or "\\" in name or "\x00" in name:
                        raise BundleInstallError("UNSAFE_ARCHIVE_PATH", "invalid archive member path")
                    normalized = PurePosixPath(name.rstrip("/") if member.isdir() else name)
                    if (
                        normalized.is_absolute()
                        or any(part in {"", ".", ".."} for part in normalized.parts)
                        or normalized.as_posix() != (name.rstrip("/") if member.isdir() else name)
                    ):
                        raise BundleInstallError("UNSAFE_ARCHIVE_PATH", "archive path is not canonical")
                    relative = normalized.as_posix()
                    if relative in seen:
                        raise BundleInstallError("DUPLICATE_ARCHIVE_PATH", "archive repeats a member path")
                    seen.add(relative)

                    if member.isdir():
                        if relative not in expected_directories:
                            raise BundleInstallError(
                                "UNEXPECTED_ARCHIVE_PATH", f"unexpected directory: {relative}"
                            )
                        continue
                    if not member.isfile() or relative not in expected_files:
                        raise BundleInstallError(
                            "UNEXPECTED_ARCHIVE_PATH",
                            f"unexpected or non-regular archive member: {relative}",
                        )

                    maximum = {
                        _POLICY_FILE: MAX_POLICY_BYTES,
                        _REPORT_FILE: MAX_TEST_REPORT_BYTES,
                        f"recovery/{sensor_id}/recover.py": MAX_RECOVERY_SOURCE_BYTES,
                    }[relative]
                    if member.size < 1 or member.size > maximum:
                        raise BundleInstallError(
                            "INVALID_MEMBER_SIZE", f"invalid size for {relative}"
                        )
                    total_size += member.size
                    if total_size > MAX_EXTRACTED_BYTES:
                        raise BundleInstallError(
                            "EXTRACTED_SIZE_LIMIT", "expanded bundle exceeds the size limit"
                        )
                    reader = bundle.extractfile(member)
                    if reader is None:
                        raise BundleInstallError(
                            "ARCHIVE_READ_FAILED", f"cannot read {relative}"
                        )
                    content = reader.read(member.size + 1)
                    if len(content) != member.size:
                        raise BundleInstallError(
                            "TRUNCATED_MEMBER", f"archive member size mismatch: {relative}"
                        )
                    extracted[relative] = content
        except BundleInstallError:
            raise
        except (OSError, tarfile.TarError, EOFError) as exc:
            raise BundleInstallError("INVALID_ARCHIVE", "bundle is not a valid gzip tar archive") from exc

        if set(extracted) != expected_files:
            raise BundleInstallError(
                "MISSING_ARCHIVE_MEMBER",
                f"bundle must contain exactly: {', '.join(sorted(expected_files))}",
            )
        return extracted

    @staticmethod
    def _validate_contents(
        files: dict[str, bytes],
        manifest: RecoveryBundleManifest,
        current_policy: FSMPolicy,
    ) -> tuple[FSMPolicy, RecoveryRule, str, str]:
        policy_bytes = files[_POLICY_FILE]
        report_bytes = files[_REPORT_FILE]
        recovery_path = manifest.recovery_entrypoint
        recovery_bytes = files[recovery_path]
        BundleInstaller._validate_recovery_entrypoint(recovery_bytes)
        policy_digest = hashlib.sha256(policy_bytes).hexdigest()
        report_digest = hashlib.sha256(report_bytes).hexdigest()
        recovery_digest = hashlib.sha256(recovery_bytes).hexdigest()

        if report_digest != manifest.test_report_sha256:
            raise BundleInstallError(
                "TEST_REPORT_HASH_MISMATCH", "sandbox report does not match signed hash"
            )
        report = BundleInstaller._validate_sandbox_report(
            report_bytes,
            manifest,
            recovery_digest,
            policy_digest,
        )

        try:
            candidate = FSMPolicy.from_json(policy_bytes)
        except (ValueError, TypeError) as exc:
            raise BundleInstallError("INVALID_FSM_POLICY", str(exc)) from exc
        if candidate.version != manifest.fsm_version:
            raise BundleInstallError(
                "FSM_VERSION_MISMATCH", "FSM rules version does not match signed manifest"
            )
        if manifest.base_fsm_version == manifest.fsm_version:
            raise BundleInstallError(
                "NON_ADVANCING_FSM_VERSION",
                "bundle target FSM version must differ from its base version",
            )
        if current_policy.version != manifest.base_fsm_version:
            if current_policy.version != manifest.fsm_version:
                raise BundleInstallError(
                    "BASE_VERSION_MISMATCH", "active FSM version does not match bundle base"
                )
            # Idempotent transfer of an already-active bundle.
            if candidate != current_policy:
                raise BundleInstallError(
                    "ACTIVE_POLICY_MISMATCH", "bundle rules differ from the active FSM policy"
                )
        rule = candidate.find_rule(manifest.sensor_id, manifest.physical_fault_id)
        if (
            rule is None
            or rule.bundle_id != manifest.bundle_id
            or rule.recovery_entrypoint != manifest.recovery_entrypoint
        ):
            raise BundleInstallError(
                "TARGET_RULE_MISMATCH", "FSM policy lacks the signed bundle's fixed target rule"
            )
        if current_policy.version == manifest.base_fsm_version:
            try:
                expected_policy = current_policy.with_rule(rule, version=manifest.fsm_version)
            except ValueError as exc:
                raise BundleInstallError("INVALID_FSM_POLICY", str(exc)) from exc
            if candidate != expected_policy:
                raise BundleInstallError(
                    "UNAUTHORIZED_POLICY_CHANGE",
                    "bundle may only add or replace its target rule; safety limits and other rules are fixed",
                )
        return candidate, rule, recovery_digest, policy_digest

    @staticmethod
    def _validate_recovery_entrypoint(source: bytes) -> None:
        try:
            validate_recovery_source(source, maximum_bytes=MAX_RECOVERY_SOURCE_BYTES)
        except RecoverySourceError as exc:
            raise BundleInstallError(
                "RECOVERY_ENTRYPOINT_INVALID", str(exc)
            ) from exc

    @staticmethod
    def _validate_sandbox_report(
        report_bytes: bytes,
        manifest: RecoveryBundleManifest,
        recovery_digest: str,
        rules_digest: str,
    ) -> dict[str, Any]:
        try:
            report = json.loads(report_bytes)
        except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
            raise BundleInstallError("INVALID_TEST_REPORT", "sandbox report is not valid JSON") from exc
        counts_valid = (
            type(report.get("passed")) is int
            and report["passed"] > 0
            and type(report.get("failed")) is int
            and report["failed"] == 0
            and type(report.get("skipped")) is int
            and report["skipped"] == 0
        ) if isinstance(report, dict) else False
        if (
            not isinstance(report, dict)
            or report.get("status") != "PASS"
            or not counts_valid
            or report.get("sandbox_profile") != manifest.sandbox_profile
            or not isinstance(report.get("image_digest"), str)
            or not _IMAGE_DIGEST_RE.fullmatch(report["image_digest"])
            or report.get("recovery_sha256") != recovery_digest
            or report.get("fsm_rules_sha256") != rules_digest
        ):
            raise BundleInstallError(
                "SANDBOX_REPORT_REJECTED",
                "sandbox report must pass all tests and bind profile, image, source, and FSM hashes",
            )
        return report

    def _promote(
        self,
        files: dict[str, bytes],
        signed_manifest: object,
        manifest: RecoveryBundleManifest,
        candidate: FSMPolicy,
        rule: RecoveryRule,
        recovery_digest: str,
        rules_digest: str,
        current_policy: FSMPolicy,
    ) -> VerifiedBundle:
        self.bundle_root.mkdir(parents=True, exist_ok=True)
        staging_root = self.bundle_root / "staging"
        approved_root = self.bundle_root / "approved"
        if staging_root.is_symlink() or approved_root.is_symlink():
            raise BundleInstallError(
                "UNSAFE_BUNDLE_ROOT", "staging and approved paths cannot be symlinks"
            )
        staging_root.mkdir(parents=True, exist_ok=True)
        approved_root.mkdir(parents=True, exist_ok=True)
        final_dir = approved_root / manifest.bundle_id
        if final_dir.is_symlink():
            raise BundleInstallError(
                "BUNDLE_PATH_SYMLINK", "approved bundle path cannot be a symlink"
            )
        current_pointer = self._load_pointer(optional=True)
        already_active = (
            current_pointer is not None
            and current_pointer.get("bundle_id") == manifest.bundle_id
        )
        if (
            current_pointer is not None
            and (
                current_pointer["fsm_version"] != current_policy.version
                or current_pointer["fsm_rules_sha256"]
                != hashlib.sha256(current_policy.to_json().encode("utf-8")).hexdigest()
            )
        ):
            raise BundleInstallError(
                "ACTIVE_POLICY_MISMATCH",
                "active pointer rules do not match the edge policy",
            )
        if current_policy.version == manifest.fsm_version and not already_active:
            raise BundleInstallError(
                "ACTIVE_POINTER_MISMATCH",
                "FSM policy version claims this bundle but active pointer does not",
            )

        temporary_dir = Path(tempfile.mkdtemp(
            prefix=f".{manifest.bundle_id}.",
            dir=staging_root,
        ))
        try:
            for relative, content in files.items():
                destination = temporary_dir.joinpath(*PurePosixPath(relative).parts)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(content)
            manifest_bytes = json.dumps(
                signed_manifest,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
            (temporary_dir / _MANIFEST_FILE).write_bytes(manifest_bytes)

            if final_dir.exists():
                if not self._same_bundle_tree(final_dir, temporary_dir):
                    raise BundleInstallError(
                        "BUNDLE_ID_COLLISION",
                        "an approved bundle with this ID has different contents",
                    )
                shutil.rmtree(temporary_dir)
            else:
                os.replace(temporary_dir, final_dir)

            pointer = self._make_pointer(
                manifest,
                manifest_bytes,
                recovery_digest,
                rules_digest,
            )
            self._verify_approved_directory(final_dir, pointer)
            if not already_active:
                if current_pointer is not None:
                    self._atomic_write(
                        self.bundle_root / _PREVIOUS_POINTER_FILE,
                        json.dumps(
                            current_pointer,
                            sort_keys=True,
                            separators=(",", ":"),
                        ).encode("utf-8"),
                    )
                self._atomic_write(
                    self.bundle_root / _ACTIVE_POINTER_FILE,
                    json.dumps(
                        pointer,
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("utf-8"),
                )
            return VerifiedBundle(
                manifest=manifest,
                signed_manifest=dict(signed_manifest),
                policy=candidate,
                rule=rule,
                directory=final_dir,
                recovery_sha256=recovery_digest,
                rules_sha256=rules_digest,
                active_pointer=pointer,
            )
        except Exception:
            if temporary_dir.exists():
                shutil.rmtree(temporary_dir)
            raise

    @staticmethod
    def _same_bundle_tree(existing: Path, staged: Path) -> bool:
        try:
            existing_entries = list(existing.rglob("*"))
            staged_entries = list(staged.rglob("*"))
            if any(path.is_symlink() for path in existing_entries + staged_entries):
                return False
            existing_directories = {
                path.relative_to(existing).as_posix()
                for path in existing_entries
                if path.is_dir()
            }
            staged_directories = {
                path.relative_to(staged).as_posix()
                for path in staged_entries
                if path.is_dir()
            }
            existing_files = {
                path.relative_to(existing).as_posix(): path.read_bytes()
                for path in existing_entries
                if path.is_file()
            }
            staged_files = {
                path.relative_to(staged).as_posix(): path.read_bytes()
                for path in staged_entries
                if path.is_file()
            }
        except OSError:
            return False
        return (
            existing_files == staged_files
            and existing_directories == staged_directories
        )

    @staticmethod
    def _make_pointer(
        manifest: RecoveryBundleManifest,
        manifest_bytes: bytes,
        recovery_digest: str,
        rules_digest: str,
    ) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "bundle_id": manifest.bundle_id,
            "incident_id": manifest.incident_id,
            "sensor_id": manifest.sensor_id,
            "physical_fault_id": manifest.physical_fault_id,
            "base_fsm_version": manifest.base_fsm_version,
            "fsm_version": manifest.fsm_version,
            "recovery_entrypoint": manifest.recovery_entrypoint,
            "package_sha256": manifest.package_sha256,
            "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
            "recovery_sha256": recovery_digest,
            "fsm_rules_sha256": rules_digest,
        }

    def _load_pointer(self, *, optional: bool) -> dict[str, Any] | None:
        path = self.bundle_root / _ACTIVE_POINTER_FILE
        if not path.exists():
            if optional:
                return None
            raise BundleInstallError("MISSING_ACTIVE_POINTER", "active bundle pointer is missing")
        if path.is_symlink() or not path.is_file():
            raise BundleInstallError(
                "INVALID_ACTIVE_POINTER", "active bundle pointer must be a regular file"
            )
        try:
            pointer = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise BundleInstallError("INVALID_ACTIVE_POINTER", "active bundle pointer is invalid") from exc
        self._validate_pointer(pointer)
        approved_root = self.bundle_root / "approved"
        if approved_root.is_symlink():
            raise BundleInstallError(
                "ACTIVE_BUNDLE_MISSING", "approved bundle root cannot be a symlink"
            )
        directory = approved_root / pointer["bundle_id"]
        if directory.is_symlink() or not directory.is_dir():
            raise BundleInstallError(
                "ACTIVE_BUNDLE_MISSING", "active bundle directory does not exist"
            )
        self._verify_approved_directory(directory, pointer)
        return pointer

    def _verify_approved_directory(
        self,
        directory: Path,
        pointer: dict[str, Any],
    ) -> None:
        """Recheck installed files and signature before reuse or rollback."""
        expected_recovery = pointer["recovery_entrypoint"]
        expected_directories = {
            "recovery",
            f"recovery/{pointer['sensor_id']}",
        }
        expected_files = {
            _MANIFEST_FILE,
            _POLICY_FILE,
            _REPORT_FILE,
            expected_recovery,
        }
        entries = list(directory.rglob("*"))
        if any(path.is_symlink() for path in entries):
            raise BundleInstallError(
                "APPROVED_BUNDLE_TAMPERED", "approved bundle contains a symbolic link"
            )
        actual_files = {
            path.relative_to(directory).as_posix()
            for path in entries
            if path.is_file()
        }
        actual_directories = {
            path.relative_to(directory).as_posix()
            for path in entries
            if path.is_dir()
        }
        if (
            actual_files != expected_files
            or actual_directories != expected_directories
        ):
            raise BundleInstallError(
                "APPROVED_BUNDLE_TAMPERED", "approved bundle file set has changed"
            )
        limits = {
            _MANIFEST_FILE: 32_000,
            _POLICY_FILE: MAX_POLICY_BYTES,
            _REPORT_FILE: MAX_TEST_REPORT_BYTES,
            expected_recovery: MAX_RECOVERY_SOURCE_BYTES,
        }
        try:
            for name, maximum in limits.items():
                if (directory / name).stat().st_size > maximum:
                    raise BundleInstallError(
                        "APPROVED_BUNDLE_TAMPERED", f"approved {name} exceeds its size limit"
                    )
        except OSError as exc:
            raise BundleInstallError(
                "APPROVED_BUNDLE_TAMPERED", "approved bundle files are unavailable"
            ) from exc
        try:
            manifest_bytes = (directory / _MANIFEST_FILE).read_bytes()
            signed_manifest = json.loads(manifest_bytes)
            body = verify_document(signed_manifest, self.verify_key)
            manifest = RecoveryBundleManifest.from_dict(body)
            policy_bytes = (directory / _POLICY_FILE).read_bytes()
            report_bytes = (directory / _REPORT_FILE).read_bytes()
            recovery_bytes = directory.joinpath(*PurePosixPath(expected_recovery).parts).read_bytes()
            report = self._validate_sandbox_report(
                report_bytes,
                manifest,
                hashlib.sha256(recovery_bytes).hexdigest(),
                hashlib.sha256(policy_bytes).hexdigest(),
            )
            policy = FSMPolicy.from_json(policy_bytes)
        except BundleInstallError as exc:
            raise BundleInstallError(
                "APPROVED_BUNDLE_TAMPERED", "approved bundle report no longer verifies"
            ) from exc
        except (OSError, ValueError, TypeError, SecurityError, FaultContractError) as exc:
            raise BundleInstallError(
                "APPROVED_BUNDLE_TAMPERED", "approved bundle signature or files are invalid"
            ) from exc

        manifest_digest = hashlib.sha256(manifest_bytes).hexdigest()
        recovery_digest = hashlib.sha256(recovery_bytes).hexdigest()
        rules_digest = hashlib.sha256(policy_bytes).hexdigest()
        report_digest = hashlib.sha256(report_bytes).hexdigest()
        rule = policy.find_rule(manifest.sensor_id, manifest.physical_fault_id)
        if (
            manifest_digest != pointer["manifest_sha256"]
            or manifest.bundle_id != pointer["bundle_id"]
            or manifest.incident_id != pointer["incident_id"]
            or manifest.sensor_id != pointer["sensor_id"]
            or manifest.physical_fault_id != pointer["physical_fault_id"]
            or manifest.base_fsm_version != pointer["base_fsm_version"]
            or manifest.fsm_version != pointer["fsm_version"]
            or manifest.recovery_entrypoint != expected_recovery
            or manifest.package_sha256 != pointer["package_sha256"]
            or policy.version != pointer["fsm_version"]
            or recovery_digest != pointer["recovery_sha256"]
            or rules_digest != pointer["fsm_rules_sha256"]
            or report_digest != manifest.test_report_sha256
            or rule is None
            or rule.bundle_id != manifest.bundle_id
            or rule.recovery_entrypoint != manifest.recovery_entrypoint
        ):
            raise BundleInstallError(
                "APPROVED_BUNDLE_TAMPERED",
                "approved bundle no longer matches its signed metadata",
            )

    @staticmethod
    def _validate_pointer(pointer: object) -> None:
        required = {
            "schema_version", "bundle_id", "incident_id", "sensor_id",
            "physical_fault_id", "base_fsm_version", "fsm_version",
            "recovery_entrypoint", "package_sha256", "manifest_sha256",
            "recovery_sha256", "fsm_rules_sha256",
        }
        if (
            not isinstance(pointer, dict)
            or set(pointer) != required
            or type(pointer.get("schema_version")) is not int
            or pointer.get("schema_version") != 1
        ):
            raise BundleInstallError("INVALID_ACTIVE_POINTER", "active pointer schema is invalid")
        for name in (
            "bundle_id", "incident_id", "base_fsm_version", "fsm_version"
        ):
            value = pointer.get(name)
            if not isinstance(value, str) or not _POINTER_ID_RE.fullmatch(value):
                raise BundleInstallError(
                    "INVALID_ACTIVE_POINTER", f"invalid {name} in active pointer"
                )
        sensor_id = pointer.get("sensor_id")
        physical_fault_id = pointer.get("physical_fault_id")
        if (
            not isinstance(sensor_id, str)
            or sensor_id not in SUPPORTED_PHYSICAL_FAULTS
            or not isinstance(physical_fault_id, str)
            or physical_fault_id not in SUPPORTED_PHYSICAL_FAULTS[sensor_id]
        ):
            raise BundleInstallError("INVALID_ACTIVE_POINTER", "invalid sensor/fault target")
        entrypoint = pointer.get("recovery_entrypoint")
        if (
            not isinstance(entrypoint, str)
            or PurePosixPath(entrypoint)
            != PurePosixPath("recovery") / sensor_id / "recover.py"
        ):
            raise BundleInstallError("INVALID_ACTIVE_POINTER", "invalid recovery entrypoint")
        for name in (
            "package_sha256", "manifest_sha256", "recovery_sha256",
            "fsm_rules_sha256",
        ):
            value = pointer.get(name)
            if not isinstance(value, str) or not _POINTER_HASH_RE.fullmatch(value):
                raise BundleInstallError(
                    "INVALID_ACTIVE_POINTER", f"invalid {name} in active pointer"
                )

    @staticmethod
    def _atomic_write(path: Path, content: bytes) -> None:
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{path.name}.",
            dir=path.parent,
        )
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_name, path)
        except Exception:
            try:
                os.unlink(temporary_name)
            except OSError:
                pass
            raise
