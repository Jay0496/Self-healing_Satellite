"""Coverage inventory for all physical fault IDs currently in the injector."""

from __future__ import annotations

from ground.diagnosis.sensor_experts import SENSOR_EXPERTS
from shared.protocol import SUPPORTED_PHYSICAL_FAULTS


def fault_coverage_matrix() -> list[dict[str, object]]:
    """Return every known fault and its explicit not-yet-validated status."""
    rows = []
    for sensor_id in sorted(SUPPORTED_PHYSICAL_FAULTS):
        profile = SENSOR_EXPERTS[sensor_id]
        for physical_fault_id in sorted(SUPPORTED_PHYSICAL_FAULTS[sensor_id]):
            rows.append({
                "sensor_id": sensor_id,
                "physical_fault_id": physical_fault_id,
                "expert_profile": sensor_id,
                "scenario_fixture": "PENDING",
                "read_only_probe": "INTERFACE_ONLY",
                "sandbox_fixture": "PENDING",
                "generated_fix": "NOT_VALIDATED",
                "coverage_status": "UNVALIDATED",
                "probe_signals": list(profile.postcondition_signals),
            })
    return rows


def coverage_complete(matrix: list[dict[str, object]] | None = None) -> bool:
    """True only when each fault has scenario, probe, sandbox, and generated-fix proof."""
    rows = fault_coverage_matrix() if matrix is None else matrix
    expected = {
        (sensor_id, fault_id)
        for sensor_id, fault_ids in SUPPORTED_PHYSICAL_FAULTS.items()
        for fault_id in fault_ids
    }
    observed = {
        (row.get("sensor_id"), row.get("physical_fault_id"))
        for row in rows
        if (
            isinstance(row, dict)
            and isinstance(row.get("sensor_id"), str)
            and isinstance(row.get("physical_fault_id"), str)
        )
    }
    if len(rows) != len(expected) or observed != expected:
        return False
    return all(
        row.get("scenario_fixture") == "PASS"
        and row.get("read_only_probe") == "PASS"
        and row.get("sandbox_fixture") == "PASS"
        and row.get("generated_fix") == "PASS"
        and row.get("coverage_status") == "VALIDATED"
        for row in rows
    )
