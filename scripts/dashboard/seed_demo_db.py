"""Seed the dashboard database from one deterministic acceptance run.

This is a demo helper, not the live path. It refuses to overwrite an existing
database unless ``--force`` is supplied, so a receiver/worker database is not
clobbered by accident.

    python -m scripts.dashboard.seed_demo_db --force
    docker compose -f ground/dashboard/compose.yaml up -d
"""

from __future__ import annotations

import argparse
import shutil
import sqlite3
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ground.storage.audit_store import GroundAuditStore
from ground.storage.dashboard_views import create_dashboard_views
from scripts.acceptance.run_system import REPO_ROOT, run_acceptance
from scripts.dashboard.sync_dashboard_db import sync_once

DEFAULT_OUTPUT = REPO_ROOT / "ground" / "ingestion" / "received.sqlite3"


def _copy_database(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    if temporary.exists():
        temporary.unlink()
    source_db = sqlite3.connect(str(source))
    target_db = sqlite3.connect(str(temporary))
    try:
        source_db.backup(target_db)
    finally:
        source_db.close()
        target_db.close()
    temporary.replace(destination)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Seed the Grafana database with one acceptance run"
    )
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--sensor", default="ina219")
    parser.add_argument("--fault", default="power_down")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--keep-workspace", action="store_true")
    args = parser.parse_args(argv)

    if args.output.exists() and not args.force:
        print(
            f"[DASHBOARD] {args.output} already exists; use --force to replace it"
        )
        return 2
    try:
        report = run_acceptance(
            sensor_id=args.sensor,
            physical_fault_id=args.fault,
            keep_workspace=True,
            sandbox="fixture",
        )
    except Exception as exc:
        print(f"[DASHBOARD] acceptance seed failed: {type(exc).__name__}: {exc}")
        return 1
    if report.get("status") != "PASS" or not report.get("workspace"):
        print("[DASHBOARD] acceptance seed did not pass; no database written")
        return 1
    workspace = Path(report["workspace"])
    source = workspace / "ground.db"
    try:
        _copy_database(source, args.output)
        # Ensure the audit table exists so the read-only audit view is queryable
        # even when the acceptance run kept its audit chain in a separate file.
        audit = GroundAuditStore(args.output)
        audit.close()
        create_dashboard_views(args.output)
        sync_once(args.output, args.output.parent / "dashboard.sqlite3")
    finally:
        if not args.keep_workspace:
            shutil.rmtree(workspace, ignore_errors=True)
    print(
        f"[DASHBOARD] seeded {args.output} "
        f"scenario={report['scenario_id']} bundle={report['bundle']['bundle_id']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
