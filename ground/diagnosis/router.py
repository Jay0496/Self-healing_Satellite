"""Route a persisted incident to one canonical sensor expert profile."""

from __future__ import annotations

from typing import Any, Iterable

from ground.diagnosis.investigator import build_evidence_timeline, evidence_issues
from ground.diagnosis.sensor_experts import analyze_incident, route_sensor_expert
from shared.protocol import IncidentPackage


def route_incident(
    package: IncidentPackage,
    *,
    audit_entries: Iterable[dict[str, Any]] = (),
) -> dict[str, Any]:
    """Investigate and route; return a proposal only, never execute a fix."""
    package.validate()
    profile = route_sensor_expert(package.sensor_id)
    timeline = build_evidence_timeline(package, audit_entries=audit_entries)
    diagnosis = analyze_incident(package, evidence_timeline=timeline)
    return {
        "incident_id": package.incident_id,
        "scenario_id": package.scenario_id,
        "sensor_id": profile.sensor_id,
        "timeline": timeline,
        "evidence_issues": list(evidence_issues(package)),
        "expert_profile": profile.sensor_id,
        "diagnosis": diagnosis,
        "deployment_permitted": False,
    }
