"""Shared wire contracts for flight, ground, and simulator components."""

from .telemetry import PROTOCOL_VERSION, TelemetryRecord, TelemetryValidationError
from .faults import (
    FAULT_PROTOCOL_VERSION,
    INCIDENT_EVENTS,
    FaultDetectionEvent,
    FaultInjectionResult,
    FaultContractError,
    FaultScenario,
    IncidentPackage,
    RecoveryBundleManifest,
    SensorProbeReading,
    SUPPORTED_PHYSICAL_FAULTS,
    incident_event_uid,
    scenario_id_for_fault,
)

__all__ = [
    "PROTOCOL_VERSION",
    "TelemetryRecord",
    "TelemetryValidationError",
    "FAULT_PROTOCOL_VERSION",
    "INCIDENT_EVENTS",
    "FaultDetectionEvent",
    "FaultInjectionResult",
    "FaultContractError",
    "FaultScenario",
    "SensorProbeReading",
    "IncidentPackage",
    "RecoveryBundleManifest",
    "SUPPORTED_PHYSICAL_FAULTS",
    "incident_event_uid",
    "scenario_id_for_fault",
]
