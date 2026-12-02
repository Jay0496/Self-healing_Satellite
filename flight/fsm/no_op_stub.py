"""Trusted no-op behavior for false positives and uncertain scenarios."""

from __future__ import annotations

from typing import Any


def run_no_op_stub(*, reason: str, scenario_id: str | None = None) -> dict[str, Any]:
    """Return a safe no-op result; this function never receives a sensor adapter."""
    return {
        "action": "NO_OP_STUB",
        "status": "NO_ACTION",
        "reason": reason[:256],
        "scenario_id": scenario_id,
        "sensor_writes": 0,
    }
