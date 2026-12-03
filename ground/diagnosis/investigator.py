"""Build a typed evidence timeline without interpreting log text as instructions."""

from __future__ import annotations

import json
import math
from datetime import datetime
import re
from typing import Any, Iterable

from shared.protocol import IncidentPackage

_REASON_CODE_RE = re.compile(r"^[A-Z0-9_.:-]{1,128}$")
_AUDIT_KIND_RE = re.compile(r"^[A-Z0-9_.:-]{1,64}$")


def build_evidence_timeline(
    package: IncidentPackage,
    *,
    audit_entries: Iterable[dict[str, Any]] = (),
) -> list[dict[str, Any]]:
    """Return a chronological, JSON-safe incident timeline.

    Free-form injector/probe/audit messages are intentionally excluded. Their
    content is untrusted; only validated fields and stable references enter
    the structured evidence timeline.
    """
    package.validate()
    timeline: list[dict[str, Any]] = []

    def add(
        occurred_at: str,
        source: str,
        kind: str,
        reference: str,
        details: dict[str, Any],
        *,
        trust: str = "VALIDATED_CONTRACT",
    ) -> None:
        timestamp = datetime.fromisoformat(occurred_at.replace("Z", "+00:00"))
        timeline.append({
            "_sort_time": timestamp,
            "occurred_at": occurred_at,
            "source": source,
            "kind": kind,
            "evidence_ref": reference,
            "trust": trust,
            "details": details,
        })

    for record in package.telemetry_window:
        add(
            record["measurement_time"],
            "simulated_telemetry",
            "TELEMETRY_SAMPLE",
            record["sample_id"],
            {
                "signal": record["signal"],
                "value": record["value"],
                "unit": record["unit"],
                "provenance": record["provenance"],
                "quality": record["quality"],
                "transform_id": record["transform_id"],
            },
            trust="UNTRUSTED_TELEMETRY_DATA",
        )

    detection = package.detector_event
    if detection is not None:
        add(
            detection.observed_at,
            "edge_detector",
            detection.event_type,
            f"detector_event:{detection.event_id}",
            {
                "sensor_id": detection.sensor_id,
                "signal": detection.signal,
                "anomaly_score": detection.anomaly_score,
                "threshold": detection.threshold,
                "channel_residual": detection.channel_residual,
                "evidence_sample_ids": list(detection.evidence_sample_ids),
            },
        )

    injection = package.injection_result
    if injection is not None:
        add(
            injection.occurred_at,
            "physical_injector",
            f"PHYSICAL_FAULT_{injection.status}",
            f"injector_command:{injection.command_id}",
            {
                "sensor_id": injection.sensor_id,
                "physical_fault_id": injection.physical_fault_id,
                "status": injection.status,
                "register": injection.register,
                "original_value": injection.original_value,
                "modified_value": injection.modified_value,
            },
        )

    for probe in package.probe_readings:
        add(
            probe.observed_at,
            "read_only_sensor_probe",
            f"SENSOR_PROBE_{probe.status}",
            f"probe:{probe.sensor_id}:{probe.sample_sequence}",
            {
                "sensor_id": probe.sensor_id,
                "status": probe.status,
                "values": probe.values,
                "units": probe.units,
                "sample_sequence": probe.sample_sequence,
                "error_count": len(probe.errors),
            },
        )

    for entry in audit_entries:
        item = _safe_audit_item(entry)
        if item is None:
            continue
        occurred_at, reference, kind, details = item
        add(
            occurred_at,
            "flight_audit",
            kind,
            reference,
            details,
            trust="UNTRUSTED_AUDIT_METADATA",
        )

    add(
        package.created_at,
        "edge_fsm",
        package.event_type,
        f"incident:{package.incident_id}",
        {
            "incident_id": package.incident_id,
            "scenario_id": package.scenario_id,
            "sensor_id": package.sensor_id,
            "physical_fault_id": package.physical_fault_id,
            "attempt_count": package.attempt_count,
            "fsm_version": package.fsm_version,
            "bundle_id": package.active_bundle_id,
            "reason_code": (
                package.reason
                if _REASON_CODE_RE.fullmatch(package.reason)
                else "UNCLASSIFIED"
            ),
        },
    )

    ordered = sorted(
        enumerate(timeline),
        key=lambda item: (item[1]["_sort_time"], item[0]),
    )
    result = []
    for _, item in ordered:
        item.pop("_sort_time")
        result.append(item)
    return result


def evidence_issues(package: IncidentPackage) -> tuple[str, ...]:
    """Report gaps and contradictions without proposing a repair."""
    package.validate()
    issues: list[str] = []
    if package.detector_event is None:
        issues.append("MISSING_DETECTOR_RESULT")
    if package.injection_result is None:
        issues.append("MISSING_INJECTOR_RESULT")
    if not package.probe_readings:
        issues.append("MISSING_SENSOR_PROBE")
    elif all(reading.status == "READ_ERROR" for reading in package.probe_readings):
        issues.append("SENSOR_PROBE_UNAVAILABLE")
    if not package.telemetry_window:
        issues.append("MISSING_TELEMETRY_WINDOW")
    elif not any(
        record.get("provenance") == "fault_injected"
        for record in package.telemetry_window
    ):
        issues.append("NO_SIMULATED_FAULT_RECORD")
    if (
        package.detector_event is not None
        and package.detector_event.sensor_id is not None
        and package.detector_event.sensor_id != package.sensor_id
    ):
        issues.append("DETECTOR_SENSOR_CONTRADICTION")
    if (
        package.detector_event is not None
        and package.detector_event.signal is not None
        and package.detector_event.signal != package.signal
    ):
        issues.append("DETECTOR_SIGNAL_CONTRADICTION")
    if package.pre_fault_snapshot is None:
        issues.append("MISSING_PRE_FAULT_SNAPSHOT")
    return tuple(issues)


def _safe_audit_item(
    entry: object,
) -> tuple[str, str, str, dict[str, Any]] | None:
    if not isinstance(entry, dict):
        return None
    occurred_at = entry.get("recorded_at") or entry.get("occurred_at")
    event_type = entry.get("event_type")
    reference = entry.get("entry_uid") or entry.get("event_uid")
    if not all(isinstance(value, str) and value for value in (occurred_at, event_type, reference)):
        return None
    try:
        parsed = datetime.fromisoformat(occurred_at.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    raw_details = entry.get("details")
    if isinstance(raw_details, str) and len(raw_details) <= 64_000:
        try:
            decoded_details = json.loads(raw_details)
        except (json.JSONDecodeError, RecursionError):
            decoded_details = None
        if isinstance(decoded_details, dict):
            raw_details = decoded_details
    details = raw_details if isinstance(raw_details, dict) else {}
    allowed = (
        "scenario_id", "incident_id", "sensor_id", "physical_fault_id",
        "status", "command_id", "bundle_id", "fsm_version", "attempt",
    )
    selected = {}
    for key in allowed:
        if key not in details:
            continue
        value = details.get(key)
        if isinstance(value, str) and len(value) <= 128:
            selected[key] = value
        elif isinstance(value, bool) or value is None:
            selected[key] = value
        elif isinstance(value, int):
            selected[key] = value
        elif isinstance(value, float) and math.isfinite(value):
            selected[key] = value
    safe_kind = event_type if _AUDIT_KIND_RE.fullmatch(event_type) else "UNTRUSTED_EVENT"
    return occurred_at, reference[:250], safe_kind, selected
