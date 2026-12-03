"""Canonical sensor routing and conservative, evidence-based expert profiles."""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Mapping

from shared.protocol import IncidentPackage, SUPPORTED_PHYSICAL_FAULTS


class UnknownSensorExpert(ValueError):
    """No curated expert exists for the incident's canonical physical sensor."""


@dataclass(frozen=True, slots=True)
class SensorExpertProfile:
    sensor_id: str
    model_signals: tuple[str, ...]
    monitored_signals: tuple[str, ...]
    operations_by_fault: Mapping[str, tuple[str, ...]]
    postcondition_signals: tuple[str, ...]

    @property
    def supported_faults(self) -> frozenset[str]:
        return frozenset(self.operations_by_fault)


def _operations(sensor_id: str) -> Mapping[str, tuple[str, ...]]:
    fault_ids = SUPPORTED_PHYSICAL_FAULTS[sensor_id]
    operations = ("read_sensor", "read_register", "write_register")
    return MappingProxyType({
        fault_id: operations for fault_id in fault_ids
    })


SENSOR_EXPERTS: Mapping[str, SensorExpertProfile] = MappingProxyType({
    "ina219": SensorExpertProfile(
        sensor_id="ina219",
        model_signals=("Battery_Voltage", "bus_voltage_v", "current_ma", "power_mw"),
        monitored_signals=("bus_voltage_v", "current_ma", "power_mw"),
        operations_by_fault=_operations("ina219"),
        postcondition_signals=("bus_voltage_v", "current_ma"),
    ),
    "mpu6050": SensorExpertProfile(
        sensor_id="mpu6050",
        model_signals=(
            "X_Coarse_Spin", "Y_Coarse_Spin", "Z_Coarse_Spin",
            "gyro_x_dps", "gyro_y_dps", "gyro_z_dps",
            "accel_x_g", "accel_y_g", "accel_z_g",
            "roll_deg", "pitch_deg", "yaw_deg",
        ),
        monitored_signals=(
            "gyro_x_dps", "gyro_y_dps", "gyro_z_dps",
            "accel_x_g", "accel_y_g", "accel_z_g",
        ),
        operations_by_fault=_operations("mpu6050"),
        postcondition_signals=(
            "gyro_x_dps", "gyro_y_dps", "gyro_z_dps",
            "accel_x_g", "accel_y_g", "accel_z_g",
        ),
    ),
    "bmp280": SensorExpertProfile(
        sensor_id="bmp280",
        model_signals=(
            "Battery_Temp", "NanoCom_Temp", "temperature_c", "pressure_hpa",
        ),
        monitored_signals=("temperature_c", "pressure_hpa"),
        operations_by_fault=_operations("bmp280"),
        postcondition_signals=("temperature_c", "pressure_hpa"),
    ),
})


def route_sensor_expert(sensor_id: str) -> SensorExpertProfile:
    """Route by the canonical physical sensor ID only, never by model signal text."""
    try:
        return SENSOR_EXPERTS[sensor_id]
    except (KeyError, TypeError) as exc:
        raise UnknownSensorExpert(f"unsupported physical sensor expert: {sensor_id}") from exc


def analyze_incident(
    package: IncidentPackage,
    *,
    evidence_timeline: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return a proposal contract; this function never performs sensor I/O."""
    package.validate()
    profile = route_sensor_expert(package.sensor_id)
    citations = list(package.evidence_refs)
    if evidence_timeline:
        citations.extend(
            item["evidence_ref"]
            for item in evidence_timeline
            if isinstance(item, dict) and isinstance(item.get("evidence_ref"), str)
        )
    citations = list(dict.fromkeys(citations))[:128]

    def no_solution(reason: str) -> dict[str, Any]:
        return {
            "sensor_id": package.sensor_id,
            "physical_fault_id": package.physical_fault_id,
            "status": "NO_SOLUTION",
            "diagnosis": reason,
            "confidence": 0.0,
            "cited_evidence": citations,
            "fix_intent": None,
            "adapter_operations": [],
            "postcondition": None,
        }

    operations = profile.operations_by_fault.get(package.physical_fault_id)
    if operations is None:
        return no_solution("UNSUPPORTED_SENSOR_FAULT_PAIR")
    if package.signal not in profile.model_signals:
        return no_solution("UNMAPPED_MODEL_SIGNAL_FOR_SENSOR")
    if not package.telemetry_window:
        return no_solution("SIMULATED_TELEMETRY_EVIDENCE_REQUIRED")
    matching_fault_samples = [
        record for record in package.telemetry_window
        if record.get("provenance") == "fault_injected"
        and record.get("signal") == package.signal
    ]
    if not matching_fault_samples:
        return no_solution("SIMULATED_FAULT_SIGNAL_NOT_CORROBORATED")

    detector = package.detector_event
    if detector is None:
        return no_solution("DETECTOR_RESULT_REQUIRED")
    if detector.event_type != "ANOMALY_DETECTED" or detector.sensor_id is None:
        return no_solution("DETECTOR_SENSOR_ATTRIBUTION_REQUIRED")
    telemetry_sample_ids = {
        record.get("sample_id")
        for record in package.telemetry_window
        if isinstance(record.get("sample_id"), str)
    }
    if not telemetry_sample_ids.intersection(detector.evidence_sample_ids):
        return no_solution("DETECTOR_TELEMETRY_CORRELATION_MISSING")
    if (
        detector.sensor_id != package.sensor_id
    ):
        return no_solution("CONTRADICTORY_DETECTOR_SENSOR")
    if (
        detector.signal is not None
        and detector.signal != package.signal
    ):
        return no_solution("CONTRADICTORY_DETECTOR_SIGNAL")

    injection = package.injection_result
    if injection is None:
        return no_solution("INJECTOR_RESULT_REQUIRED")
    if (
        injection.sensor_id != package.sensor_id
        or injection.physical_fault_id != package.physical_fault_id
    ):
        return no_solution("INJECTOR_TARGET_MISMATCH")
    if injection.status not in {"INJECTED", "DUPLICATE_IGNORED"}:
        return no_solution("PHYSICAL_FAULT_NOT_CONFIRMED")

    if not package.probe_readings:
        return no_solution("READ_ONLY_PROBE_REQUIRED")
    latest = package.probe_readings[-1]
    if latest.sensor_id != package.sensor_id:
        return no_solution("PROBE_SENSOR_MISMATCH")
    if latest.status == "HEALTHY":
        return {
            "sensor_id": package.sensor_id,
            "physical_fault_id": package.physical_fault_id,
            "status": "NO_ACTION",
            "diagnosis": "SENSOR_ALREADY_HEALTHY",
            "confidence": 0.9,
            "cited_evidence": citations,
            "fix_intent": None,
            "adapter_operations": [],
            "postcondition": {
                "sensor_id": package.sensor_id,
                "required_status": "HEALTHY",
                "consecutive_samples": 3,
            },
        }
    if latest.status != "FAULTED":
        return no_solution("PHYSICAL_PROBE_NOT_HEALTHY_OR_FAULT_CONFIRMED")
    snapshot = package.pre_fault_snapshot
    if not isinstance(snapshot, dict) or snapshot.get("original_value") is None:
        return no_solution("PRE_FAULT_CONFIGURATION_SNAPSHOT_REQUIRED")

    return {
        "sensor_id": package.sensor_id,
        "physical_fault_id": package.physical_fault_id,
        "status": "READY_FOR_SANDBOX",
        "diagnosis": "CONFIGURATION_FAULT_CONFIRMED_BY_INDEPENDENT_PROBE",
        "confidence": 0.95 if injection.status == "INJECTED" else 0.9,
        "cited_evidence": citations,
        "fix_intent": "RESTORE_PRE_FAULT_CONFIGURATION",
        "adapter_operations": list(operations),
        "postcondition": {
            "sensor_id": package.sensor_id,
            "required_status": "HEALTHY",
            "consecutive_samples": 3,
            "signals": list(profile.postcondition_signals),
        },
    }
