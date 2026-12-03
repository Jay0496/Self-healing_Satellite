"""Publish a consistent, non-WAL snapshot of the live ground DB for Grafana.

The Grafana SQLite plugin can fail with SQLITE_IOERR_SHMOPEN when it reads a
live WAL database through a Windows bind mount. The ground DB remains the
system of record; this helper copies it with SQLite's backup API and switches
the copy to DELETE journal mode for reliable read-only dashboard queries.

    python -m scripts.dashboard.sync_dashboard_db --watch
    python -m scripts.dashboard.sync_dashboard_db --once
"""

from __future__ import annotations

import argparse
import sqlite3
import sys
import time
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ground.storage.dashboard_views import create_dashboard_views, view_names

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SOURCE = ROOT / "ground" / "ingestion" / "received.sqlite3"
DEFAULT_TARGET = ROOT / "ground" / "ingestion" / "dashboard.sqlite3"


def sync_once(source: str | Path, target: str | Path) -> None:
    source_path = Path(source)
    target_path = Path(target)
    if not source_path.is_file():
        raise FileNotFoundError(source_path)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    source_db = sqlite3.connect(
        f"file:{source_path}?mode=ro",
        uri=True,
        timeout=15,
    )
    target_db = sqlite3.connect(target_path, timeout=15)
    try:
        target_db.execute("PRAGMA busy_timeout=15000")
        source_db.backup(target_db)
        target_db.execute("PRAGMA journal_mode=DELETE")
        if not view_names(target_db):
            create_dashboard_views(target_db)
        target_db.commit()
    finally:
        target_db.close()
        source_db.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Copy the live ground DB to a non-WAL dashboard snapshot"
    )
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--target", type=Path, default=DEFAULT_TARGET)
    parser.add_argument("--interval", type=float, default=1.0)
    parser.add_argument("--watch", action="store_true")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)
    if not 0.1 <= args.interval <= 60:
        print("[DASHBOARD] interval must be in [0.1, 60]", file=sys.stderr)
        return 2
    if not args.watch and not args.once:
        args.once = True

    counter = 0
    try:
        while True:
            try:
                sync_once(args.source, args.target)
                counter += 1
                if not args.quiet and (counter == 1 or counter % 10 == 0):
                    print(
                        f"[DASHBOARD] synced {args.source} -> {args.target} "
                        f"count={counter}",
                        flush=True,
                    )
            except Exception as exc:
                print(
                    f"[DASHBOARD] sync failed: {type(exc).__name__}: {exc}",
                    file=sys.stderr,
                    flush=True,
                )
                if args.once:
                    return 1
            if args.once:
                return 0
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("[DASHBOARD] stopping", flush=True)
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
