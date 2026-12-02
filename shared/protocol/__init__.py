"""Shared wire contracts for flight, ground, and simulator components."""

from .telemetry import PROTOCOL_VERSION, TelemetryRecord, TelemetryValidationError
from .faults import (
    FAULT_PROTOCOL_VERSION,
    FaultContractError,
    FaultScenario,
    IncidentPackage,
    RecoveryBundleManifest,
    SensorProbeReading,
)

__all__ = [
    "PROTOCOL_VERSION",
    "TelemetryRecord",
    "TelemetryValidationError",
    "FAULT_PROTOCOL_VERSION",
    "FaultContractError",
    "FaultScenario",
    "SensorProbeReading",
    "IncidentPackage",
    "RecoveryBundleManifest",
]
