"""Poll and process durable ``NO_SOLUTION`` jobs on the ground station.

The worker stops at ``READY_FOR_REVIEW``. It cannot approve, sign, transfer, or
activate a candidate; those actions remain in the interactive approval and
file-only SCP commands.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Callable

from flight.fsm.policy import FSMPolicy
from ground.diagnosis.config import (
    GroundConfigurationError,
    load_ground_settings,
)
from ground.diagnosis.manager import GroundRecoveryAgent
from ground.ingestion.receiver import GroundStore

DEFAULT_GROUND_DB = Path("ground/ingestion/received.sqlite3")
DEFAULT_POLICY = Path("ground/diagnosis/base_fsm.json")
DEFAULT_CANDIDATES = Path("ground/diagnosis/candidates")


class GroundIncidentWorker:
    """Process pending incident jobs without crossing the human approval gate."""

    def __init__(
        self,
        store: GroundStore,
        agent: GroundRecoveryAgent,
        base_policy: FSMPolicy,
        *,
        on_result: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        base_policy.validate()
        self.store = store
        self.agent = agent
        self.base_policy = base_policy
        self.on_result = on_result or (
            lambda value: print(
                json.dumps(value, sort_keys=True, separators=(",", ":")),
                flush=True,
            )
        )

    def process_once(self, *, limit: int = 20) -> tuple[dict[str, Any], ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("limit must be an integer in [1, 100]")
        results = []
        for job in self.store.pending_incident_jobs(limit=limit):
            event_uid = job["event_uid"]
            try:
                result = self.agent.process_queued_job(
                    self.store,
                    event_uid,
                    self.base_policy,
                )
                report = {
                    "event_uid": event_uid,
                    "incident_id": result.incident_id,
                    "status": result.status,
                    "reason_code": result.reason_code,
                    "candidate_dir": (
                        str(result.candidate_dir)
                        if result.candidate_dir is not None
                        else None
                    ),
                    "bundle_id": result.bundle_id,
                }
            except Exception as exc:
                report = {
                    "event_uid": event_uid,
                    "incident_id": job.get("incident_id"),
                    "status": "WORKER_ERROR",
                    "reason_code": type(exc).__name__,
                    "candidate_dir": None,
                    "bundle_id": None,
                }
            self.on_result(report)
            results.append(report)
        return tuple(results)


def _arguments(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Process durable ground incident jobs to operator review"
    )
    parser.add_argument("--db", type=Path, default=DEFAULT_GROUND_DB)
    parser.add_argument("--base-policy", type=Path, default=DEFAULT_POLICY)
    parser.add_argument("--candidates", type=Path, default=DEFAULT_CANDIDATES)
    parser.add_argument("--mode", choices=("fixture", "live"), default=None)
    parser.add_argument("--poll-seconds", type=float, default=2.0)
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--once", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _arguments(argv)
    if not 0.2 <= args.poll_seconds <= 60:
        print("[GROUND AGENT] poll interval must be in [0.2, 60]", file=sys.stderr)
        return 2
    if not 1 <= args.limit <= 100:
        print("[GROUND AGENT] limit must be in [1, 100]", file=sys.stderr)
        return 2
    try:
        base_policy = FSMPolicy.from_json(args.base_policy.read_bytes())
        settings = load_ground_settings()
        if args.mode is not None and settings.mode != args.mode:
            raise GroundConfigurationError(
                "requested mode differs from GROUND_AGENT_MODE configuration"
            )
        store = GroundStore(args.db)
        agent = GroundRecoveryAgent(
            settings,
            candidates_root=args.candidates,
        )
    except (GroundConfigurationError, OSError, ValueError) as exc:
        print(
            f"[GROUND AGENT] CONFIG_ERROR {type(exc).__name__}: {exc}",
            file=sys.stderr,
            flush=True,
        )
        return 2

    worker = GroundIncidentWorker(store, agent, base_policy)
    try:
        while True:
            worker.process_once(limit=args.limit)
            if args.once:
                return 0
            time.sleep(args.poll_seconds)
    except KeyboardInterrupt:
        print("[GROUND AGENT] stopping", flush=True)
        return 0
    finally:
        agent.close()
        store.db.close()


if __name__ == "__main__":
    raise SystemExit(main())
