"""Presentation coordinator: preflight then bounded known/unseen scenario run.

The coordinator does not bypass any approval, sandbox, signature, probe, or
simulation-clear gate. It runs the reviewed acceptance pipeline and fails closed
with a complete report when a prerequisite or scenario step fails. It is
independent of Grafana; Branch 02 can consume the report files.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from flight.status import git_commit, software_version
from ground.diagnosis.config import (
    GroundAgentSettings,
    GroundConfigurationError,
    load_ground_settings,
)
from ground.storage.audit_store import GroundAuditStore
from scripts.acceptance.readiness import (
    ReadinessCheck,
    build_readiness_checks,
    check_ground_configuration,
)
from scripts.acceptance.reporting import (
    check_dicts,
    write_acceptance_json,
    write_junit_xml,
)
from scripts.acceptance.run_system import (
    DEFAULT_OUTPUT_ROOT,
    MAX_ACCEPTANCE_SECONDS,
    REPO_ROOT,
    _simulated_status,
    run_acceptance,
)

MAX_PRESENTATION_SECONDS = 180.0


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _audit_ok(db_path: str | Path | None) -> bool | None:
    if db_path is None:
        return None
    path = Path(db_path)
    if not path.exists():
        return True
    store = GroundAuditStore(path)
    try:
        chains = store.chains()
        return all(store.verify_chain(chain)["ok"] for chain in chains)
    finally:
        store.close()


def _sandbox_image_ready(sandbox: str, sensor_id: str) -> bool:
    if sandbox == "fixture":
        return True
    try:
        from ground.sandbox.runner import DockerSandboxRunner

        runner = DockerSandboxRunner()
        runner._inspect_image(f"g29-sandbox-{sensor_id}:py312-v1")
        return True
    except Exception:
        return False


def preflight(
    *,
    mode: str = "simulated",
    sensor_id: str = "ina219",
    known_fault: str | None = None,
    unseen_fault: str = "adc_disabled",
    status: Mapping[str, Any] | None = None,
    expected_commit: str | None = None,
    sandbox: str = "fixture",
    audit_db: str | Path | None = None,
    ground_mode: str = "fixture",
    ground_model: str | None = None,
    live_api_key_present: bool = False,
) -> dict[str, Any]:
    """Validate Pi, ground, audit, sandbox, and known/unseen state before any run."""
    effective = dict(status) if status is not None else _simulated_status(sensor_id)
    checks: list[ReadinessCheck] = list(
        build_readiness_checks(
            effective,
            sensor_id=sensor_id,
            physical_fault_id=unseen_fault,
            expected_commit=expected_commit,
            expected_software_version=(
                software_version(REPO_ROOT) if mode == "hil" else None
            ),
            require_test_profile=mode == "hil",
            require_injector_armed=mode == "hil",
            require_no_active_faults=mode == "hil",
            require_active_bundle=False,
            forbid_active_bundle=mode == "hil" and known_fault is None,
            require_tailnet=mode == "hil",
            require_broker=mode == "hil",
        )
    )
    if expected_commit is not None:
        checks.append(
            ReadinessCheck(
                "host_commit",
                git_commit(REPO_ROOT) == expected_commit,
                "host checkout must match the reviewed commit",
            )
        )
    if known_fault is not None:
        checks.extend(
            build_readiness_checks(
                effective,
                sensor_id=sensor_id,
                physical_fault_id=known_fault,
                require_active_bundle=mode == "hil",
            )
        )
    checks.extend(
        check_ground_configuration(
            mode=ground_mode,
            model=(
                ground_model or GroundAgentSettings().model
                if ground_mode == "live"
                else "fixture-template-v1"
            ),
            api_key_present=live_api_key_present,
            sandbox_image_ready=_sandbox_image_ready(sandbox, sensor_id),
            audit_chain_ok=_audit_ok(audit_db),
        )
    )
    values = tuple(checks)
    failures = [check.name for check in values if not check.ok]
    return {
        "status": "PASS" if not failures else "FAIL",
        "mode": mode,
        "ground_mode": ground_mode,
        "sensor_id": sensor_id,
        "known_fault": known_fault,
        "unseen_fault": unseen_fault,
        "checks": check_dicts(values),
        "failures": failures,
        "host_commit": git_commit(REPO_ROOT),
        "host_software_version": software_version(REPO_ROOT),
        "pi_status": effective,
    }


class DemoCoordinator:
    """Run ordered scenarios inside one bounded, fail-closed presentation window."""

    def __init__(
        self,
        *,
        runner: Callable[..., Mapping[str, Any]] = run_acceptance,
        clock: Callable[[], float] = time.monotonic,
        deadline_seconds: float = MAX_PRESENTATION_SECONDS,
    ) -> None:
        if (
            isinstance(deadline_seconds, bool)
            or not isinstance(deadline_seconds, (int, float))
            or not 0.1 <= float(deadline_seconds) <= MAX_ACCEPTANCE_SECONDS
        ):
            raise ValueError("deadline_seconds is outside the presentation window")
        self.runner = runner
        self.clock = clock
        self.deadline_seconds = float(deadline_seconds)

    def run(
        self,
        scenarios: list[dict[str, Any]],
        *,
        output_dir: str | Path | None = None,
        mode: str = "simulated",
        status: Mapping[str, Any] | None = None,
        expected_commit: str | None = None,
        sandbox: str = "fixture",
        ground_mode: str = "fixture",
        ground_settings: GroundAgentSettings | None = None,
        report_path: str | Path | None = None,
        junit_path: str | Path | None = None,
    ) -> dict[str, Any]:
        run_id = f"demo-{uuid.uuid4().hex[:10]}"
        output_root = Path(output_dir or DEFAULT_OUTPUT_ROOT).expanduser()
        output_root.mkdir(parents=True, exist_ok=True)
        started_at = _utc_now()
        started = self.clock()
        deadline = started + self.deadline_seconds
        results: list[dict[str, Any]] = []
        failure: str | None = None

        for spec in scenarios:
            label = str(spec.get("label", "scenario"))[:64]
            if self.clock() >= deadline:
                failure = f"DEADLINE_EXCEEDED before {label}"
                results.append(
                    {
                        "label": label,
                        "status": "FAIL",
                        "disposition": "SAFE_STOP",
                        "error": "DEADLINE_EXCEEDED",
                        "scenario_cleared": [],
                    }
                )
                break
            try:
                report = self.runner(
                    sensor_id=spec["sensor_id"],
                    physical_fault_id=spec["physical_fault_id"],
                    output_dir=output_root,
                    mode=mode,
                    status=status,
                    expected_commit=expected_commit,
                    sandbox=sandbox,
                    ground_mode=ground_mode,
                    ground_settings=ground_settings,
                    deadline_seconds=max(
                        0.1, min(MAX_ACCEPTANCE_SECONDS, deadline - self.clock())
                    ),
                )
            except Exception as exc:
                failure = f"{label}: {type(exc).__name__}: {exc}"[:500]
                results.append(
                    {
                        "label": label,
                        "status": "FAIL",
                        "disposition": "SAFE_STOP",
                        "error": failure,
                        "scenario_cleared": [],
                    }
                )
                break
            saved = dict(report)
            results.append(
                {
                    "label": label,
                    "status": saved.get("status"),
                    "disposition": saved.get("disposition"),
                    "run_id": saved.get("run_id"),
                    "scenario_id": saved.get("scenario_id"),
                    "incident_id": saved.get("incident_id"),
                    "sensor_id": saved.get("sensor_id"),
                    "physical_fault_id": saved.get("physical_fault_id"),
                    "bundle_id": (saved.get("bundle") or {}).get("bundle_id"),
                    "fsm_version": (saved.get("bundle") or {}).get("fsm_version"),
                    "sensor_probe_before": saved.get("sensor_probe_before"),
                    "sensor_probe_after": saved.get("sensor_probe_after"),
                    "sandbox_status": saved.get("sandbox_status"),
                    "audit_verification": saved.get("audit_verification"),
                    "scenario_cleared": saved.get("scenario_cleared", []),
                    "elapsed_seconds": saved.get("elapsed_seconds"),
                    "report_path": saved.get("report_path"),
                }
            )
            if saved.get("status") != "PASS":
                failure = f"{label}: {saved.get('failure', 'scenario failed')}"
                break
            if self.clock() >= deadline:
                failure = f"DEADLINE_EXCEEDED after {label}"
                break

        all_pass = failure is None and len(results) == len(scenarios) and all(
            result["status"] == "PASS" for result in results
        )
        report = {
            "status": "PASS" if all_pass else "FAIL",
            "run_id": run_id,
            "mode": mode,
            "ground_mode": ground_mode,
            "started_at": started_at,
            "finished_at": _utc_now(),
            "host_commit": git_commit(REPO_ROOT),
            "host_software_version": software_version(REPO_ROOT),
            "disposition": "FIX_VERIFIED" if all_pass else "SAFE_STOP",
            "failure": failure,
            "scenario_order": [result["label"] for result in results],
            "scenarios": results,
            "audit_verification": {
                "scenarios_verified": sum(
                    1
                    for result in results
                    if (result.get("audit_verification") or {}).get("ok") is True
                )
            },
            "elapsed_seconds": round(max(0.0, self.clock() - started), 3),
        }
        json_path = Path(report_path) if report_path else output_root / f"{run_id}.json"
        write_acceptance_json(report, json_path)
        xml_path = Path(junit_path) if junit_path else output_root / f"{run_id}.xml"
        write_junit_xml(
            {
                **report,
                "scenario_id": run_id,
                "checks": [],
                "phases": [
                    {
                        "name": result["label"],
                        "status": result["status"],
                        "elapsed_seconds": result.get("elapsed_seconds") or 0.0,
                        "detail": result.get("error", ""),
                    }
                    for result in results
                ],
                "failure": failure,
            },
            xml_path,
        )
        report["report_path"] = str(json_path)
        report["junit_path"] = str(xml_path)
        return report


def _status_from_file(path: str | Path | None) -> dict[str, Any] | None:
    if path is None:
        return None
    value = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("status file must contain a JSON object")
    return value


def _arguments(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Bounded known/unseen presentation coordinator")
    parser.add_argument("command", choices=("preflight", "run"))
    parser.add_argument("--mode", choices=("simulated", "hil"), default="simulated")
    parser.add_argument("--sensor", default="ina219")
    parser.add_argument("--known-fault", default=None)
    parser.add_argument("--unseen-fault", default="adc_disabled")
    parser.add_argument("--known-sensor", default=None)
    parser.add_argument("--unseen-sensor", default=None)
    parser.add_argument("--status-file", type=Path, default=None)
    parser.add_argument("--expected-commit", default=None)
    parser.add_argument("--sandbox", choices=("fixture", "docker"), default="fixture")
    parser.add_argument("--ground-mode", choices=("fixture", "live"), default="fixture")
    parser.add_argument("--audit-db", type=Path, default=None)
    parser.add_argument("--output-dir", type=Path, default=None)
    parser.add_argument("--report", type=Path, default=None)
    parser.add_argument("--junit-xml", type=Path, default=None)
    parser.add_argument("--deadline-seconds", type=float, default=MAX_PRESENTATION_SECONDS)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _arguments(argv)
    try:
        status = _status_from_file(args.status_file)
    except (OSError, ValueError) as exc:
        print(f"[FINAL] STATUS_FILE_INVALID {exc}", file=sys.stderr, flush=True)
        return 2
    if args.mode == "hil" and status is None:
        print(
            "[FINAL] HIL preflight requires --status-file from `python -m flight.status`",
            file=sys.stderr,
            flush=True,
        )
        return 2
    ground_settings = None
    if args.ground_mode == "live":
        try:
            loaded = load_ground_settings()
            ground_settings = GroundAgentSettings(
                mode="live",
                model=loaded.model,
                timeout_seconds=loaded.timeout_seconds,
                api_key=loaded.api_key if loaded.mode == "live" else None,
            )
        except (GroundConfigurationError, OSError):
            # Report a failed readiness check; never echo values from .env.
            ground_settings = GroundAgentSettings(mode="live")
    preflight_report = preflight(
        mode=args.mode,
        sensor_id=args.sensor,
        known_fault=args.known_fault,
        unseen_fault=args.unseen_fault,
        status=status,
        expected_commit=args.expected_commit,
        sandbox=args.sandbox,
        audit_db=args.audit_db,
        ground_mode=args.ground_mode,
        ground_model=ground_settings.model if ground_settings else None,
        live_api_key_present=bool(ground_settings and ground_settings.api_key),
    )
    if args.command == "preflight":
        print(json.dumps(preflight_report, indent=2, sort_keys=True), flush=True)
        return 0 if preflight_report["status"] == "PASS" else 1
    if preflight_report["status"] != "PASS":
        print(
            "[FINAL] PREFLIGHT FAILED: " + ", ".join(preflight_report["failures"]),
            file=sys.stderr,
            flush=True,
        )
        return 1

    scenarios = []
    if args.known_fault:
        scenarios.append(
            {
                "label": "known",
                "sensor_id": args.known_sensor or args.sensor,
                "physical_fault_id": args.known_fault,
            }
        )
    scenarios.append(
        {
            "label": "unseen",
            "sensor_id": args.unseen_sensor or args.sensor,
            "physical_fault_id": args.unseen_fault,
        }
    )
    try:
        report = DemoCoordinator(deadline_seconds=args.deadline_seconds).run(
            scenarios,
            output_dir=args.output_dir,
            mode=args.mode,
            status=status,
            expected_commit=args.expected_commit,
            sandbox=args.sandbox,
            ground_mode=args.ground_mode,
            ground_settings=ground_settings,
            report_path=args.report,
            junit_path=args.junit_xml,
        )
    except Exception as exc:
        print(
            f"[FINAL] FAIL {type(exc).__name__}: {exc}",
            file=sys.stderr,
            flush=True,
        )
        return 1
    print(
        f"[FINAL] {report['status']} disposition={report['disposition']} "
        f"scenarios={','.join(report['scenario_order'])} "
        f"elapsed={report['elapsed_seconds']}s",
        flush=True,
    )
    print(f"[FINAL] report={report['report_path']}", flush=True)
    print(f"[FINAL] junit={report['junit_path']}", flush=True)
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
