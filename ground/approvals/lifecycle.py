"""Write approval decisions to both the audit chain and the dashboard store."""

from __future__ import annotations

from typing import Any, Protocol


class LifecycleStore(Protocol):
    def record_bundle_approval(self, **kwargs: Any) -> None:
        """Persist one bundle approval/rejection row."""


class GroundLifecycleAudit:
    """Audit adapter that also records the bundle lifecycle for Grafana.

    ``BundleApprovalService`` only knows the ``append(event_type, details)``
    protocol. Wrapping the real audit log here keeps the approval gate intact
    while making the decision queryable from the same ground database as the
    incident and agent-run rows.
    """

    def __init__(self, audit: Any, store: LifecycleStore) -> None:
        self.audit = audit
        self.store = store

    def append(self, event_type: str, details: dict[str, Any]):
        entry = self.audit.append(event_type, details)
        if event_type == "RECOVERY_BUNDLE_APPROVED":
            approval_status = "APPROVED_SIGNED"
        elif event_type == "RECOVERY_BUNDLE_REJECTED":
            approval_status = "REJECTED"
        else:
            return entry
        self.store.record_bundle_approval(
            bundle_id=details["bundle_id"],
            incident_id=details["incident_id"],
            scenario_id=details.get("scenario_id"),
            sensor_id=details.get("sensor_id"),
            physical_fault_id=details.get("physical_fault_id"),
            base_fsm_version=details.get("base_fsm_version"),
            fsm_version=details.get("fsm_version"),
            recovery_sha256=details.get("recovery_sha256"),
            package_sha256=details.get("package_sha256"),
            approval_status=approval_status,
            approved_by=details.get("approved_by"),
            approved_at=details.get("approved_at"),
        )
        return entry
