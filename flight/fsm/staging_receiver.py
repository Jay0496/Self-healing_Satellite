"""Receive, verify, and activate signed recovery bundles from SCP staging.

The ground host transfers only two files over Tailscale SCP:

    <bundle_id>.tar.gz
    <bundle_id>.manifest.json

This module never runs a remote install command and never executes candidate
code. It pairs the files, calls :class:`BundleInstaller` (signature, package
hash, exact archive members, sandbox report, and policy scope), then reports the
verified bundle to an activation callback.

Invalid pairs are quarantined instead of retried forever. Partial transfers are
left untouched until their partner file arrives.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from flight.fsm.bundle_installer import (
    BundleInstallError,
    BundleInstaller,
    VerifiedBundle,
)
from flight.fsm.policy import FSMPolicy
from shared.security.channel import SecurityError
from shared.security.signing import verify_document

MAX_MANIFEST_BYTES = 32_000
MAX_ARCHIVE_BYTES = 200_000_000
_PAIR_RE = re.compile(
    r"^(?P<bundle_id>[A-Za-z0-9][A-Za-z0-9._:-]{0,127})\.(?P<kind>tar\.gz|manifest\.json)$"
)


class StagingReceiveError(RuntimeError):
    """A staged transfer is malformed or cannot be processed."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class StagedBundleResult:
    """Outcome of one staged bundle pair."""

    bundle_id: str
    status: str
    reason: str | None = None
    verified: VerifiedBundle | None = None


class StagingReceiver:
    """Pair and install SCP-staged bundles without executing their code."""

    def __init__(
        self,
        installer: BundleInstaller,
        staging_root: str | Path,
        *,
        current_policy: FSMPolicy | Callable[[], FSMPolicy],
        on_activated: Callable[[VerifiedBundle], None] | None = None,
        quarantine_root: str | Path | None = None,
    ) -> None:
        self.installer = installer
        self.staging_root = Path(staging_root).expanduser().absolute()
        self.quarantine_root = Path(
            quarantine_root or (self.staging_root / "rejected")
        ).expanduser().absolute()
        if callable(current_policy):
            self._policy_getter = current_policy
        else:
            current_policy.validate()
            self._policy_getter = lambda: current_policy
        self.on_activated = on_activated or (lambda _verified: None)

    def scan_once(
        self,
        *,
        expected_incident_id: str | None = None,
        now: float | None = None,
    ) -> tuple[StagedBundleResult, ...]:
        """Process every complete pair; return one result per manifest."""
        if self.staging_root.is_symlink():
            raise StagingReceiveError(
                "UNSAFE_STAGING_ROOT", "staging root cannot be a symbolic link"
            )
        if not self.staging_root.is_dir():
            return ()
        manifests = sorted(
            path
            for path in self.staging_root.iterdir()
            if path.name.endswith(".manifest.json")
        )
        results: list[StagedBundleResult] = []
        for manifest_path in manifests:
            match = _PAIR_RE.fullmatch(manifest_path.name)
            if match is None:
                continue
            bundle_id = match.group("bundle_id")
            archive_path = self.staging_root / f"{bundle_id}.tar.gz"
            if not self._regular_file(manifest_path) or not self._regular_file(
                archive_path
            ):
                # A partial SCP transfer is completed by a later scan.
                results.append(
                    StagedBundleResult(
                        bundle_id=bundle_id,
                        status="INCOMPLETE",
                        reason="ARCHIVE_NOT_READY",
                    )
                )
                continue
            results.append(
                self._install_pair(
                    bundle_id,
                    archive_path,
                    manifest_path,
                    expected_incident_id=expected_incident_id,
                    now=now,
                )
            )
        return tuple(results)

    def _install_pair(
        self,
        bundle_id: str,
        archive_path: Path,
        manifest_path: Path,
        *,
        expected_incident_id: str | None,
        now: float | None,
    ) -> StagedBundleResult:
        try:
            if manifest_path.stat().st_size > MAX_MANIFEST_BYTES:
                raise StagingReceiveError(
                    "MANIFEST_TOO_LARGE", "staged manifest exceeds the size limit"
                )
            if archive_path.stat().st_size > MAX_ARCHIVE_BYTES:
                raise StagingReceiveError(
                    "ARCHIVE_TOO_LARGE", "staged archive exceeds the size limit"
                )
            try:
                signed_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise StagingReceiveError(
                    "MANIFEST_INVALID", "staged manifest is not valid JSON"
                ) from exc
            if not isinstance(signed_manifest, dict):
                raise StagingReceiveError(
                    "MANIFEST_INVALID", "staged manifest must be a JSON object"
                )
            try:
                body = verify_document(signed_manifest, self.installer.verify_key)
            except (SecurityError, TypeError, ValueError) as exc:
                raise StagingReceiveError(
                    "MANIFEST_SIGNATURE_INVALID",
                    "staged manifest signature is invalid",
                ) from exc
            if body.get("bundle_id") != bundle_id:
                raise StagingReceiveError(
                    "BUNDLE_ID_MISMATCH",
                    "staged file name does not match the signed bundle ID",
                )
            verified = self.installer.install(
                archive_path,
                signed_manifest,
                self._policy_getter(),
                expected_incident_id=expected_incident_id,
            )
            if verified.manifest.bundle_id != bundle_id:
                raise StagingReceiveError(
                    "BUNDLE_ID_MISMATCH",
                    "staged file name does not match the signed bundle ID",
                )
        except BundleInstallError as exc:
            self._quarantine(bundle_id, archive_path, manifest_path, exc.reason, now)
            return StagedBundleResult(
                bundle_id=bundle_id, status="REJECTED", reason=exc.reason
            )
        except StagingReceiveError as exc:
            self._quarantine(bundle_id, archive_path, manifest_path, exc.reason, now)
            return StagedBundleResult(
                bundle_id=bundle_id, status="REJECTED", reason=exc.reason
            )
        except Exception as exc:  # pragma: no cover - defensive service boundary
            reason = f"INSTALL_INTERNAL_ERROR:{type(exc).__name__}"
            self._quarantine(bundle_id, archive_path, manifest_path, reason, now)
            return StagedBundleResult(
                bundle_id=bundle_id, status="REJECTED", reason=reason
            )

        archive_path.unlink(missing_ok=True)
        manifest_path.unlink(missing_ok=True)
        try:
            self.on_activated(verified)
        except Exception as exc:  # pragma: no cover - callback is caller-owned
            # The bundle is already atomically active; report the activation
            # callback error without pretending the install failed.
            return StagedBundleResult(
                bundle_id=bundle_id,
                status="INSTALLED_CALLBACK_FAILED",
                reason=f"CALLBACK_ERROR:{type(exc).__name__}",
                verified=verified,
            )
        return StagedBundleResult(
            bundle_id=bundle_id,
            status="INSTALLED",
            verified=verified,
        )

    def _quarantine(
        self,
        bundle_id: str,
        archive_path: Path,
        manifest_path: Path,
        reason: str,
        now: float | None,
    ) -> None:
        """Move a rejected pair aside so it is not retried on every scan."""
        target = self.quarantine_root / bundle_id
        try:
            target.mkdir(parents=True, exist_ok=True)
            for source in (archive_path, manifest_path):
                if source.is_file() and not source.is_symlink():
                    os.replace(source, target / source.name)
            (target / "error.json").write_text(
                json.dumps(
                    {
                        "bundle_id": bundle_id,
                        "reason": reason,
                        "rejected_at": time.time() if now is None else now,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ),
                encoding="utf-8",
            )
        except OSError:
            # Quarantine failure must not hide the install result. The next
            # scan retries only because the files remain in staging.
            return

    @staticmethod
    def _regular_file(path: Path) -> bool:
        try:
            return path.is_file() and not path.is_symlink()
        except OSError:
            return False


def _current_policy(installer: BundleInstaller, fallback: FSMPolicy) -> FSMPolicy:
    pointer = installer.bundle_root / "active_bundle.json"
    if not pointer.is_file() or pointer.is_symlink():
        return fallback
    try:
        active = json.loads(pointer.read_text(encoding="utf-8"))
        return installer.load_approved_bundle(active["bundle_id"]).policy
    except (OSError, ValueError, KeyError, TypeError, BundleInstallError):
        return fallback


def _load_public_key(path: Path):
    from cryptography.hazmat.primitives import serialization

    try:
        return serialization.load_pem_public_key(path.read_bytes())
    except (OSError, ValueError) as exc:
        raise StagingReceiveError(
            "VERIFY_KEY_INVALID", "verify key is not a readable PEM public key"
        ) from exc


def _arguments(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify and activate SCP-staged signed recovery bundles"
    )
    parser.add_argument("--staging", type=Path, required=True)
    parser.add_argument("--bundles", type=Path, required=True)
    parser.add_argument("--verify-key", type=Path, required=True)
    parser.add_argument("--base-policy", type=Path, required=True)
    parser.add_argument("--expected-incident", default=None)
    parser.add_argument("--poll-seconds", type=float, default=2.0)
    parser.add_argument("--once", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _arguments(argv)
    try:
        base_policy = FSMPolicy.from_json(args.base_policy.read_bytes())
        installer = BundleInstaller(args.bundles, _load_public_key(args.verify_key))
    except (OSError, ValueError, TypeError, StagingReceiveError) as exc:
        print(f"[STAGING] CONFIG_ERROR {exc}", file=sys.stderr, flush=True)
        return 2
    receiver = StagingReceiver(
        installer,
        args.staging,
        current_policy=lambda: _current_policy(installer, base_policy),
    )
    poll = max(0.2, min(float(args.poll_seconds), 30.0))
    while True:
        for result in receiver.scan_once(expected_incident_id=args.expected_incident):
            print(
                json.dumps(
                    {
                        "bundle_id": result.bundle_id,
                        "status": result.status,
                        "reason": result.reason,
                        "fsm_version": (
                            result.verified.policy.version
                            if result.verified is not None
                            else None
                        ),
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ),
                flush=True,
            )
        if args.once:
            return 0
        time.sleep(poll)


if __name__ == "__main__":
    raise SystemExit(main())
