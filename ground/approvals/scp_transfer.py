"""File-only SCP transfer of an approved signed bundle over a Tailscale target."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from shared.protocol import RecoveryBundleManifest
from shared.security.channel import SecurityError
from shared.security.signing import verify_document

REMOTE_STAGING_DIRECTORY = "/var/lib/self-healing-satellite/staging"
MAX_TRANSFER_SECONDS = 60
MAX_BUNDLE_BYTES = 200_000_000
MAX_MANIFEST_BYTES = 32_000
_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_TAILSCALE_IPV6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")


class BundleTransferError(RuntimeError):
    """A signed package was rejected or file transfer failed."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class BundleTransferResult:
    bundle_id: str
    incident_id: str
    scenario_id: str
    sensor_id: str
    physical_fault_id: str
    base_fsm_version: str
    fsm_version: str
    tailscale_host: str
    remote_archive: str
    remote_manifest: str
    package_sha256: str
    bytes_transferred: int


def verify_approved_bundle(
    bundle_dir: str | Path,
    verify_key: Ed25519PublicKey,
) -> tuple[RecoveryBundleManifest, Path, Path]:
    """Verify local signature and package digest before starting SCP."""
    root = Path(bundle_dir).expanduser()
    if root.is_symlink() or not root.is_dir():
        raise BundleTransferError("BUNDLE_DIRECTORY_INVALID")
    archive = root / "bundle.tar.gz"
    manifest_path = root / "manifest.json"
    if (
        archive.is_symlink()
        or manifest_path.is_symlink()
        or not archive.is_file()
        or not manifest_path.is_file()
    ):
        raise BundleTransferError("APPROVED_BUNDLE_FILES_MISSING")
    try:
        if manifest_path.stat().st_size > MAX_MANIFEST_BYTES:
            raise BundleTransferError("APPROVED_MANIFEST_TOO_LARGE")
        signed = json.loads(manifest_path.read_text(encoding="utf-8"))
        body = verify_document(signed, verify_key)
        manifest = RecoveryBundleManifest.from_dict(body)
        archive_size = archive.stat().st_size
        if (
            archive_size < 1
            or archive_size > MAX_BUNDLE_BYTES
            or archive_size != manifest.package_size
        ):
            raise BundleTransferError("APPROVED_BUNDLE_SIZE_MISMATCH")
        package_bytes = archive.read_bytes()
    except (OSError, ValueError, TypeError, SecurityError) as exc:
        raise BundleTransferError("APPROVED_BUNDLE_SIGNATURE_INVALID") from exc
    if (
        archive.stat().st_size != manifest.package_size
        or hashlib.sha256(package_bytes).hexdigest() != manifest.package_sha256
    ):
        raise BundleTransferError("APPROVED_BUNDLE_HASH_MISMATCH")
    if root.name != manifest.bundle_id:
        raise BundleTransferError("APPROVED_BUNDLE_ID_MISMATCH")
    return manifest, archive, manifest_path


def _validate_tailscale_host(host: str) -> str:
    if not isinstance(host, str) or not host or len(host) > 253:
        raise BundleTransferError("TAILSCALE_HOST_INVALID")
    cleaned = host.strip().rstrip(".")
    try:
        address = ipaddress.ip_address(cleaned)
    except ValueError:
        if (
            not cleaned.lower().endswith(".ts.net")
            or any(
                not re.fullmatch(r"[A-Za-z0-9-]{1,63}", part)
                for part in cleaned.split(".")
            )
        ):
            raise BundleTransferError(
                "TAILSCALE_HOST_REQUIRED",
                )
        return cleaned
    if isinstance(address, ipaddress.IPv4Address):
        if address not in ipaddress.ip_network("100.64.0.0/10"):
            raise BundleTransferError("TAILSCALE_IP_REQUIRED")
    elif address in _TAILSCALE_IPV6:
        return f"[{address.compressed}]"
    else:
        raise BundleTransferError("TAILSCALE_IP_REQUIRED")
    return cleaned


def transfer_approved_bundle(
    bundle_dir: str | Path,
    *,
    tailscale_host: str,
    username: str,
    verify_key: Ed25519PublicKey,
    scp_executable: str = "scp",
    timeout_seconds: int = MAX_TRANSFER_SECONDS,
) -> BundleTransferResult:
    """Transfer only the signed archive and manifest; no SSH remote command runs."""
    if not isinstance(username, str) or not _USER_RE.fullmatch(username):
        raise BundleTransferError("SSH_USERNAME_INVALID")
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, int)
        or not 1 <= timeout_seconds <= MAX_TRANSFER_SECONDS
    ):
        raise BundleTransferError("TRANSFER_TIMEOUT_INVALID")
    host = _validate_tailscale_host(tailscale_host)
    manifest, archive, manifest_path = verify_approved_bundle(bundle_dir, verify_key)
    remote_archive_path = f"{REMOTE_STAGING_DIRECTORY}/{manifest.bundle_id}.tar.gz"
    remote_manifest_path = f"{REMOTE_STAGING_DIRECTORY}/{manifest.bundle_id}.manifest.json"
    destination_prefix = f"{username}@{host}:"
    commands = [
        [scp_executable, "-B", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes",
         "-oConnectTimeout=10", str(archive.resolve()), destination_prefix + remote_archive_path],
        [scp_executable, "-B", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes",
         "-oConnectTimeout=10", str(manifest_path.resolve()), destination_prefix + remote_manifest_path],
    ]
    for command in commands:
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise BundleTransferError("SCP_TIMEOUT") from exc
        except OSError as exc:
            raise BundleTransferError("SCP_UNAVAILABLE") from exc
        if result.returncode != 0:
            raise BundleTransferError("SCP_TRANSFER_FAILED")
    return BundleTransferResult(
        bundle_id=manifest.bundle_id,
        incident_id=manifest.incident_id,
        scenario_id=manifest.scenario_id,
        sensor_id=manifest.sensor_id,
        physical_fault_id=manifest.physical_fault_id,
        base_fsm_version=manifest.base_fsm_version,
        fsm_version=manifest.fsm_version,
        tailscale_host=host,
        remote_archive=remote_archive_path,
        remote_manifest=remote_manifest_path,
        package_sha256=manifest.package_sha256,
        bytes_transferred=archive.stat().st_size + manifest_path.stat().st_size,
    )
