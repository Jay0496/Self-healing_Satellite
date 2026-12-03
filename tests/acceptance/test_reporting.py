import json
import xml.etree.ElementTree as ET

from scripts.acceptance.reporting import (
    check_dicts,
    phase,
    write_acceptance_json,
    write_junit_xml,
)
from scripts.acceptance.readiness import ReadinessCheck


def test_junit_and_json_capture_checks_phases_and_redact_secrets(tmp_path):
    report = {
        "status": "FAIL",
        "scenario_id": "scenario-1",
        "elapsed_seconds": 1.25,
        "started_at": "2026-12-02T10:00:00Z",
        "failure": "probe unhealthy",
        "checks": check_dicts(
            [ReadinessCheck("pi_probe_healthy", False, "sensor faulted")]
        ),
        "phases": [phase("inject", "PASS", elapsed_seconds=0.2, detail="injected")],
        "api_key": "must-not-leak",
        "nested": {"fault_key": "must-not-leak-either"},
    }

    json_path = write_acceptance_json(report, tmp_path / "acceptance.json")
    junit_path = write_junit_xml(report, tmp_path / "acceptance.xml")

    saved = json.loads(json_path.read_text(encoding="utf-8"))
    assert saved["api_key"] == "[REDACTED]"
    assert saved["nested"]["fault_key"] == "[REDACTED]"
    assert "must-not-leak" not in json_path.read_text(encoding="utf-8")

    suite = ET.parse(junit_path).getroot()
    assert suite.tag == "testsuite"
    assert suite.attrib["tests"] == "3"
    assert suite.attrib["failures"] == "2"
    names = [case.attrib["name"] for case in suite.findall("testcase")]
    assert names == [
        "readiness.pi_probe_healthy",
        "phase.inject",
        "scenario.scenario-1",
    ]
