"""Read-only Pi status/version handshake for acceptance and preflight checks.

The report is intentionally bounded and secret-free. It includes the software
identity, active bundle pointer, actual read-only probe sample, injector
presence flags (never the key), saved fault IDs, and optional broker reachability.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from flight.telemetry.pi_reader import (
    PiSensorReader,
    build_pi_sensor_probe,
    default_sensor_policies,
)
from flight.telemetry.sensor_probe import SensorProbe

STATUS_SCHEMA_VERSION = 1
DEFAULT_BUNDLE_ROOT = Path("/var/lib/self-healing-satellite/bundles")
DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[1]
_COMMIT_RE = re.compile(r"^[0-9a-f]{7,64}$")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def git_commit(repo_root: str | Path | None = None) -> str | None:
    """Return the checked-out commit without invoking Git or reading secrets."""
    configured = os.environ.get("G29_GIT_COMMIT")
    if isinstance(configured, str) and _COMMIT_RE.fullmatch(configured):
        return configured
    root = Path(repo_root or DEFAULT_REPO_ROOT)
    git_dir = root / ".git"
    try:
        if git_dir.is_file():
            marker = git_dir.read_text(encoding="utf-8").strip()
            if not marker.startswith("gitdir:"):
                return None
            git_dir = (root / marker.split(":", 1)[1].strip()).resolve()
        head = (git_dir / "HEAD").read_text(encoding="utf-8").strip()
        if _COMMIT_RE.fullmatch(head):
            return head
        if not head.startswith("ref:"):
            return None
        ref_name = head.split(":", 1)[1].strip()
        if not ref_name or ".." in ref_name.split("/"):
            return None
        ref_path = git_dir / ref_name
        if ref_path.is_file():
            value = ref_path.read_text(encoding="utf-8").strip()
            return value if _COMMIT_RE.fullmatch(value) else None
        packed = git_dir / "packed-refs"
        if packed.is_file():
            for line in packed.read_text(encoding="utf-8").splitlines():
                if not line or line.startswith(("#", "^")):
                    continue
                value, _, name = line.partition(" ")
                if name == ref_name and _COMMIT_RE.fullmatch(value):
                    return value
    except (OSError, UnicodeDecodeError):
        return None
    return None


def software_version(repo_root: str | Path | None = None) -> str:
    root = Path(repo_root or DEFAULT_REPO_ROOT)
    value = (root / "VERSION").read_text(encoding="utf-8").strip() if (root / "VERSION").is_file() else ""
    if not value:
        value = os.environ.get("G29_SOFTWARE_VERSION", "0.1.0")
    return value[:64] if isinstance(value, str) and value else "0.1.0"


def read_active_bundle(bundle_root: str | Path | None = None) -> dict[str, Any] | None:
    """Return a safe subset of ``active_bundle.json`` when present."""
    root = Path(bundle_root or DEFAULT_BUNDLE_ROOT)
    pointer = root / "active_bundle.json"
    try:
        if pointer.is_symlink() or not pointer.is_file() or pointer.stat().st_size > 32_000:
            return None
        data = json.loads(pointer.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    allowed = (
        "bundle_id",
        "incident_id",
        "scenario_id",
        "sensor_id",
        "physical_fault_id",
        "base_fsm_version",
        "fsm_version",
        "package_sha256",
        "recovery_sha256",
        "fsm_rules_sha256",
    )
    return {name: data.get(name) for name in allowed if isinstance(data.get(name), str)}


def _active_faults() -> list[dict[str, str]]:
    try:
        from flight.fault_injection.fault_state import list_active_faults
    except Exception:
        return []
    try:
        states = list_active_faults()
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return []
    result = []
    for state in states:
        if isinstance(state, dict) and isinstance(state.get("sensor"), str) and isinstance(
            state.get("fault"), str
        ):
            result.append(
                {
                    "sensor_id": state["sensor"],
                    "physical_fault_id": state["fault"],
                }
            )
    return result[:8]


def _broker_status(host: str | None, port: int | None) -> dict[str, Any] | None:
    if not host or not port:
        return None
    if not isinstance(port, int) or not 1 <= port <= 65_535:
        return {"host": str(host)[:253], "port": port, "reachable": False}
    try:
        with socket.create_connection((str(host)[:253], port), timeout=0.75):
            reachable = True
    except OSError:
        reachable = False
    return {"host": str(host)[:253], "port": port, "reachable": reachable}


def collect_pi_status(
    *,
    sensor_id: str,
    probe: SensorProbe | None = None,
    reader: PiSensorReader | None = None,
    bundle_root: str | Path | None = None,
    repo_root: str | Path | None = None,
    samples: int = 1,
    broker_host: str | None = None,
    broker_port: int | None = None,
    scenario_id: str = "status-handshake",
) -> dict[str, Any]:
    """Collect a deterministic, read-only status report from the edge device."""
    if isinstance(samples, bool) or not isinstance(samples, int) or not 1 <= samples <= 100:
        raise ValueError("samples must be an integer in [1, 100]")
    if probe is None:
        probe = build_pi_sensor_probe(reader)
    readings = [
        probe.sample(scenario_id, sensor_id).to_dict() for _ in range(samples)
    ]
    latest = readings[-1]
    healthy = all(reading.get("status") == "HEALTHY" for reading in readings)
    root = Path(repo_root or DEFAULT_REPO_ROOT)
    configured_tailnet = os.environ.get("G29_TAILSCALE_HOST")
    return {
        "schema_version": STATUS_SCHEMA_VERSION,
        "role": "pi",
        "generated_at": _utc_now(),
        "software_version": software_version(root),
        "git_commit": git_commit(root),
        "sensor_id": sensor_id,
        "probe": latest,
        "probe_samples": readings,
        "probe_healthy": healthy,
        "active_bundle": read_active_bundle(bundle_root),
        "active_faults": _active_faults(),
        "injector": {
            "armed": bool(os.environ.get("CAPSTONE_FAULT_KEY")),
            "test_profile": os.environ.get("G29_HIL_TEST_MODE") == "1",
        },
        "tailnet": {
            "host_configured": bool(configured_tailnet),
            "host": (configured_tailnet or "")[:253] or None,
        },
        "broker": _broker_status(broker_host, broker_port),
    }


def _arguments(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Emit a read-only Pi software/probe/bundle status report"
    )
    parser.add_argument("--sensor", choices=sorted(default_sensor_policies()), default="ina219")
    parser.add_argument("--samples", type=int, default=1)
    parser.add_argument("--bundle-root", type=Path, default=None)
    parser.add_argument("--repo-root", type=Path, default=None)
    parser.add_argument("--broker-host", default=None)
    parser.add_argument("--broker-port", type=int, default=None)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _arguments(argv)
    try:
        report = collect_pi_status(
            sensor_id=args.sensor,
            samples=args.samples,
            bundle_root=args.bundle_root,
            repo_root=args.repo_root,
            broker_host=args.broker_host,
            broker_port=args.broker_port,
        )
    except Exception as exc:
        print(
            json.dumps(
                {
                    "schema_version": STATUS_SCHEMA_VERSION,
                    "status": "ERROR",
                    "error": f"{type(exc).__name__}: {exc}"[:300],
                },
                sort_keys=True,
            ),
            file=sys.stderr,
            flush=True,
        )
        return 2
    print(json.dumps(report, allow_nan=False, sort_keys=True, separators=(",", ":")), flush=True)
    return 0 if report["probe_healthy"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
