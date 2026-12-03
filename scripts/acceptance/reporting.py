"""Write acceptance JSON and JUnit XML without leaking keys or raw secrets."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Iterable, Mapping

_SECRET_KEY = re.compile(r"(api[_-]?key|secret|token|password|fault[_-]?key)", re.I)


def _scrub(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {
            str(key): "[REDACTED]" if _SECRET_KEY.search(str(key)) else _scrub(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_scrub(item) for item in value]
    return value


def write_acceptance_json(report: Mapping[str, Any], path: str | Path) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(_scrub(dict(report)), allow_nan=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    return destination


def _case(
    suite: ET.Element,
    name: str,
    *,
    duration: float = 0.0,
    failure: str | None = None,
    skipped: bool = False,
) -> None:
    case = ET.SubElement(
        suite,
        "testcase",
        {
            "classname": "acceptance",
            "name": name,
            "time": f"{max(0.0, float(duration)):.3f}",
        },
    )
    if skipped:
        ET.SubElement(case, "skipped")
    elif failure:
        node = ET.SubElement(case, "failure", {"message": failure[:500]})
        node.text = failure[:5_000]


def write_junit_xml(report: Mapping[str, Any], path: str | Path) -> Path:
    """Render readiness checks, phases, and the final disposition as JUnit cases."""
    checks = [
        check for check in report.get("checks", []) if isinstance(check, Mapping)
    ]
    phases = [
        phase for phase in report.get("phases", []) if isinstance(phase, Mapping)
    ]
    overall_ok = report.get("status") == "PASS"
    tests = len(checks) + len(phases) + 1
    failures = sum(1 for check in checks if not check.get("ok"))
    failures += sum(1 for phase in phases if phase.get("status") not in {"PASS", "SKIPPED"})
    failures += 0 if overall_ok else 1
    suite = ET.Element(
        "testsuite",
        {
            "name": "g29-acceptance",
            "tests": str(tests),
            "failures": str(failures),
            "errors": "0",
            "skipped": str(sum(1 for phase in phases if phase.get("status") == "SKIPPED")),
            "time": f"{float(report.get('elapsed_seconds', 0.0)):.3f}",
            "timestamp": str(report.get("started_at", "")),
        },
    )
    for check in checks:
        _case(
            suite,
            f"readiness.{check.get('name')}",
            failure=None if check.get("ok") else str(check.get("detail", "failed")),
        )
    for phase in phases:
        status = phase.get("status")
        _case(
            suite,
            f"phase.{phase.get('name')}",
            duration=float(phase.get("elapsed_seconds", 0.0) or 0.0),
            failure=(
                None
                if status in {"PASS", "SKIPPED"}
                else str(phase.get("detail") or status or "failed")
            ),
            skipped=status == "SKIPPED",
        )
    _case(
        suite,
        f"scenario.{report.get('scenario_id', 'unknown')}",
        duration=float(report.get("elapsed_seconds", 0.0) or 0.0),
        failure=(
            None
            if overall_ok
            else str(report.get("failure") or report.get("disposition") or "failed")
        ),
    )
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(suite).write(
        destination,
        encoding="utf-8",
        xml_declaration=True,
    )
    return destination


def phase(name: str, status: str, *, elapsed_seconds: float = 0.0, detail: str = "") -> dict[str, Any]:
    return {
        "name": name,
        "status": status,
        "elapsed_seconds": round(max(0.0, elapsed_seconds), 4),
        "detail": detail[:500],
    }


def check_dicts(checks: Iterable[Any]) -> list[dict[str, Any]]:
    result = []
    for check in checks:
        if hasattr(check, "to_dict"):
            result.append(check.to_dict())
        elif isinstance(check, Mapping):
            result.append(dict(check))
        else:
            raise TypeError("readiness checks must be mappings or expose to_dict()")
    return result
