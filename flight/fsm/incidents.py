"""Convert FSM evidence into durable store-and-forward ground incidents."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any, Iterable

from shared.protocol import (
    FaultDetectionEvent,
    FaultInjectionResult,
    IncidentPackage,
    SensorProbeReading,
    TelemetryRecord,
    incident_event_uid,
)

MAX_INCIDENT_MESSAGE_BYTES = 900_000


def build_incident_event(
    details: dict[str, Any],
    *,
    telemetry_records: Iterable[TelemetryRecord | dict[str, Any]] = (),
    created_at: str | None = None,
) -> dict[str, str]:
    """Build one edge event row containing a validated incident package.

    The caller should pass the detector's referenced samples from the local
    SQLite buffer. Missing model-side fields are marked ``unattributed`` and
    are not inferred from unrelated telemetry.
    """
    if not isinstance(details, dict):
        raise ValueError("FSM incident details must be an object")

    detection = _optional_contract(
        FaultDetectionEvent,
        details.get("detector_event"),
    )
    injection = _optional_contract(
        FaultInjectionResult,
        details.get("injection_result"),
    )
    probe = _optional_contract(
        SensorProbeReading,
        details.get("latest_probe"),
    )
    records: list[dict[str, Any]] = []
    for record in telemetry_records:
        if isinstance(record, TelemetryRecord):
            payload = record.to_dict()
        else:
            payload = TelemetryRecord.from_dict(record).to_dict()
        records.append(payload)
        if len(records) > 256:
            raise ValueError("incident telemetry window exceeds 256 records")

    event_type = details.get("event_type")
    incident_id = details.get("incident_id")
    scenario_id = details.get("scenario_id")
    sensor_id = details.get("sensor_id") or (injection.sensor_id if injection else None)
    fault_id = details.get("physical_fault_id") or (
        injection.physical_fault_id if injection else None
    )
    if not isinstance(event_type, str):
        raise ValueError("FSM incident is missing event_type")
    if not isinstance(incident_id, str) or not isinstance(scenario_id, str):
        raise ValueError("FSM incident is missing incident or scenario ID")
    if not isinstance(sensor_id, str) or not isinstance(fault_id, str):
        raise ValueError("FSM incident is missing the physical sensor/fault target")

    signal = detection.signal if detection and detection.signal else "unattributed"
    simulated_fault = _simulated_fault(records) or "unattributed"
    if signal == "unattributed":
        signal = next(
            (
                record["signal"] for record in records
                if record.get("sensor_id") == sensor_id
            ),
            signal,
        )

    snapshot = None
    if injection and injection.register is not None:
        snapshot = {
            "command_id": injection.command_id,
            "occurred_at": injection.occurred_at,
            "status": injection.status,
            "sensor_id": injection.sensor_id,
            "physical_fault_id": injection.physical_fault_id,
            "register": injection.register,
            "original_value": injection.original_value,
            "modified_value": injection.modified_value,
            "source": "authenticated_fault_injection_result",
        }

    refs: list[str] = []
    if detection:
        refs.extend(detection.evidence_sample_ids)
        refs.append(f"detector_event:{detection.event_id}")
    if injection:
        refs.append(f"injector_command:{injection.command_id}")
    generation = details.get("ground_generation")
    if isinstance(generation, bool) or not isinstance(generation, int):
        raise ValueError("FSM incident ground_generation must be an integer")
    refs.append(f"ground_generation:{generation}")

    package = IncidentPackage(
        incident_id=incident_id,
        scenario_id=scenario_id,
        event_type=event_type,
        reason=str(details.get("reason", "UNSPECIFIED"))[:128],
        created_at=created_at or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        sensor_id=sensor_id,
        signal=signal,
        simulated_fault=simulated_fault,
        physical_fault_id=fault_id,
        fsm_version=str(details.get("fsm_version", "fsm-unknown")),
        attempt_count=details.get("attempt_count", 0),
        anomaly_score=detection.anomaly_score if detection else None,
        threshold=detection.threshold if detection else None,
        active_bundle_id=details.get("bundle_id"),
        telemetry_window=tuple(records),
        probe_readings=(probe,) if probe else (),
        pre_fault_snapshot=snapshot,
        evidence_refs=tuple(dict.fromkeys(refs))[:128],
        detector_event=detection,
        injection_result=injection,
    )
    event_uid = incident_event_uid(package, ground_generation=generation)
    evidence_refs = tuple(dict.fromkeys(
        (*package.evidence_refs, f"flight_event:{event_uid}")
    ))[:128]
    package = replace(package, evidence_refs=evidence_refs)
    payload = package.to_dict()
    encoded = json.dumps(
        payload,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    )
    if len(encoded.encode("utf-8")) > MAX_INCIDENT_MESSAGE_BYTES:
        raise ValueError("incident package exceeds the flight event size limit")
    return {
        "event_uid": event_uid,
        "event_time": package.created_at,
        "state": package.event_type,
        "message": encoded,
    }


def persist_fsm_incident(buffer, audit, details: dict[str, Any]) -> bool:
    """Durably queue an incident for downlink and append it to the flight audit."""
    detector = details.get("detector_event")
    sample_ids = (
        detector.get("evidence_sample_ids", [])
        if isinstance(detector, dict)
        else []
    )
    records = buffer.records_by_sample_ids(sample_ids)
    event = build_incident_event(details, telemetry_records=records)
    inserted = buffer.event(
        event["state"],
        event["message"],
        event_uid=event["event_uid"],
    )
    if inserted:
        audit.append(event["state"], json.loads(event["message"]))
    return inserted


def _optional_contract(contract, value):
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError(f"{contract.__name__} evidence must be an object")
    return contract.from_dict(value)


def _simulated_fault(records: list[dict[str, Any]]) -> str | None:
    for record in records:
        transform_id = record.get("transform_id")
        if not isinstance(transform_id, str):
            continue
        for tag in transform_id.split("|"):
            if tag.startswith("fault_") and tag.endswith("_v1"):
                return tag[len("fault_"):-len("_v1")]
    return None
