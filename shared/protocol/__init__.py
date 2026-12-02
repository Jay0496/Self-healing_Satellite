"""Shared wire contracts for flight, ground, and simulator components."""

from .telemetry import PROTOCOL_VERSION, TelemetryRecord, TelemetryValidationError
from .faults import (
    FAULT_PROTOCOL_VERSION,
    FaultDetectionEvent,
    FaultInjectionResult,
    FaultContractError,
    FaultScenario,
    IncidentPackage,
    RecoveryBundleManifest,
    SensorProbeReading,
    scenario_id_for_fault,
)

__all__ = [
    "PROTOCOL_VERSION",
    "TelemetryRecord",
    "TelemetryValidationError",
    "FAULT_PROTOCOL_VERSION",
    "FaultDetectionEvent",
    "FaultInjectionResult",
    "FaultContractError",
    "FaultScenario",
    "SensorProbeReading",
    "IncidentPackage",
    "RecoveryBundleManifest",
    "scenario_id_for_fault",
]
