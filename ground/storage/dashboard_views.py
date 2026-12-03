"""Read-only SQL views for the local Grafana mission-control dashboard.

The ground store remains the system of record. These views only project and
normalize existing rows so panels do not need to parse JSON themselves.
"""

from __future__ import annotations

import argparse
import sqlite3
from pathlib import Path

DASHBOARD_VIEWS: dict[str, str] = {
    "v_dashboard_telemetry": """
        SELECT
            sample_id,
            json_extract(payload, '$.run_id') AS run_id,
            CAST(json_extract(payload, '$.sequence') AS INTEGER) AS sequence,
            json_extract(payload, '$.sensor_id') AS sensor_id,
            json_extract(payload, '$.signal') AS signal,
            CAST(json_extract(payload, '$.value') AS REAL) AS value,
            json_extract(payload, '$.unit') AS unit,
            json_extract(payload, '$.measurement_time') AS measurement_time,
            json_extract(payload, '$.publish_time') AS publish_time,
            json_extract(payload, '$.source') AS source,
            json_extract(payload, '$.transform_id') AS transform_id,
            json_extract(payload, '$.provenance') AS provenance,
            json_extract(payload, '$.quality') AS quality,
            received_at
        FROM telemetry
        WHERE json_valid(payload)
    """,
    "v_dashboard_sensor_probe": """
        SELECT
            incidents.incident_id AS incident_id,
            incidents.scenario_id AS scenario_id,
            json_extract(incidents.package, '$.sensor_id') AS sensor_id,
            json_extract(probe.value, '$.observed_at') AS observed_at,
            json_extract(probe.value, '$.status') AS status,
            json_extract(probe.value, '$.values') AS values_json,
            json_extract(probe.value, '$.units') AS units_json,
            json_extract(probe.value, '$.errors') AS errors_json,
            CAST(json_extract(probe.value, '$.sample_sequence') AS INTEGER) AS sample_sequence,
            incidents.received_at AS received_at
        FROM incidents
        JOIN json_each(incidents.package, '$.probe_readings') AS probe
        WHERE json_valid(incidents.package)
    """,
    "v_dashboard_fsm_events": """
        SELECT
            event_uid,
            received_at,
            event_time,
            state,
            CASE
                WHEN state = 'FSM_STATE' AND json_valid(message)
                    THEN json_extract(message, '$.to')
                WHEN state LIKE 'FSM_%' THEN substr(state, 5)
                ELSE state
            END AS fsm_state,
            CASE WHEN json_valid(message) THEN json_extract(message, '$.run_id') END AS run_id,
            CASE WHEN json_valid(message) THEN json_extract(message, '$.incident_id') END AS incident_id,
            CASE WHEN json_valid(message) THEN json_extract(message, '$.scenario_id') END AS scenario_id,
            CASE WHEN json_valid(message) THEN json_extract(message, '$.sensor_id') END AS sensor_id,
            CASE WHEN json_valid(message) THEN json_extract(message, '$.physical_fault_id') END AS physical_fault_id,
            CASE WHEN json_valid(message) THEN json_extract(message, '$.bundle_id') END AS bundle_id,
            CASE WHEN json_valid(message) THEN json_extract(message, '$.ground_generation') END AS ground_generation,
            CASE WHEN json_valid(message) THEN json_extract(message, '$.attempt') END AS attempt,
            CASE WHEN json_valid(message) THEN json_extract(message, '$.reason') END AS reason,
            CASE WHEN json_valid(message) THEN json_extract(message, '$.probe.status') END AS probe_status,
            CASE WHEN json_valid(message) THEN json_extract(message, '$.probe.values') END AS probe_values_json,
            message
        FROM events
    """,
    "v_dashboard_incidents": """
        SELECT
            incident_id,
            scenario_id,
            latest_event_type,
            CAST(ground_generation AS INTEGER) AS ground_generation,
            status,
            received_at,
            resolved_at,
            CASE WHEN json_valid(package) THEN json_extract(package, '$.sensor_id') END AS sensor_id,
            CASE WHEN json_valid(package) THEN json_extract(package, '$.physical_fault_id') END AS physical_fault_id,
            CASE WHEN json_valid(package) THEN json_extract(package, '$.signal') END AS signal,
            CASE WHEN json_valid(package) THEN json_extract(package, '$.simulated_fault') END AS simulated_fault,
            CASE WHEN json_valid(package) THEN json_extract(package, '$.fsm_version') END AS fsm_version,
            CASE WHEN json_valid(package) THEN json_extract(package, '$.attempt_count') END AS attempt_count,
            CASE WHEN json_valid(package) THEN json_extract(package, '$.active_bundle_id') END AS active_bundle_id,
            CASE WHEN json_valid(package) THEN json_extract(package, '$.reason') END AS reason,
            CASE WHEN json_valid(package) THEN json_extract(package, '$.anomaly_score') END AS anomaly_score,
            CASE WHEN json_valid(package) THEN json_extract(package, '$.threshold') END AS threshold,
            package
        FROM incidents
    """,
    "v_dashboard_agent_runs": """
        SELECT
            event_uid,
            incident_id,
            bundle_id,
            status,
            reason_code,
            sensor_id,
            physical_fault_id,
            provider_mode,
            provider_model,
            sandbox_status,
            sandbox_passed,
            sandbox_failed,
            sandbox_skipped,
            sandbox_image_digest,
            candidate_path,
            recorded_at
        FROM agent_runs
    """,
    "v_dashboard_bundles": """
        SELECT
            bundle_id,
            incident_id,
            scenario_id,
            sensor_id,
            physical_fault_id,
            base_fsm_version,
            fsm_version,
            recovery_sha256,
            package_sha256,
            approval_status,
            approved_by,
            approved_at,
            transfer_status,
            transferred_at,
            tailscale_host,
            remote_archive,
            activation_status,
            activated_at,
            activation_target,
            retry_status,
            updated_at
        FROM recovery_bundles
    """,
    "v_dashboard_audit": """
        SELECT
            chain_id,
            seq,
            entry_uid,
            recorded_at,
            event_type,
            actor,
            details,
            integrity,
            received_at,
            CASE WHEN json_valid(details) THEN json_extract(details, '$.incident_id') END AS incident_id,
            CASE WHEN json_valid(details) THEN json_extract(details, '$.scenario_id') END AS scenario_id,
            CASE WHEN json_valid(details) THEN json_extract(details, '$.bundle_id') END AS bundle_id
        FROM flight_audit
    """,
    "v_dashboard_status": """
        SELECT
            (SELECT event_time FROM events ORDER BY event_time DESC, received_at DESC LIMIT 1)
                AS latest_event_time,
            (SELECT CASE
                        WHEN json_valid(message) THEN json_extract(message, '$.to')
                    END
             FROM events
             WHERE state = 'FSM_STATE'
             ORDER BY event_time DESC, received_at DESC LIMIT 1) AS latest_fsm_state,
            (SELECT COUNT(*) FROM incidents WHERE status <> 'RESOLVED')
                AS open_incidents,
            (SELECT COUNT(*) FROM incident_jobs WHERE status = 'PENDING')
                AS pending_incident_jobs,
            (SELECT bundle_id FROM recovery_bundles
             WHERE activation_status = 'ACTIVE'
             ORDER BY updated_at DESC LIMIT 1) AS active_bundle_id,
            (SELECT MAX(received_at) FROM telemetry) AS latest_telemetry_received_at,
            (SELECT MAX(received_at) FROM events) AS latest_event_received_at
    """,
}


def create_dashboard_views(
    connection: sqlite3.Connection | str | Path,
    *,
    drop_existing: bool = True,
) -> tuple[str, ...]:
    """Create the dashboard views idempotently and return their names."""
    owns_connection = not isinstance(connection, sqlite3.Connection)
    db = sqlite3.connect(str(connection)) if owns_connection else connection
    try:
        with db:
            for name, query in DASHBOARD_VIEWS.items():
                if drop_existing:
                    db.execute(f"DROP VIEW IF EXISTS {name}")
                db.execute(f"CREATE VIEW {name} AS {query}")
        return tuple(DASHBOARD_VIEWS)
    except sqlite3.Error:
        if owns_connection:
            db.rollback()
        raise
    finally:
        if owns_connection:
            db.close()


def view_names(connection: sqlite3.Connection) -> set[str]:
    rows = connection.execute(
        "SELECT name FROM sqlite_master WHERE type = 'view' AND name LIKE 'v_dashboard_%'"
    ).fetchall()
    return {row[0] for row in rows}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Create read-only dashboard views in the ground SQLite store"
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=Path("ground/ingestion/received.sqlite3"),
    )
    args = parser.parse_args(argv)
    if not args.db.is_file():
        print(f"[DASHBOARD] database not found: {args.db}")
        return 2
    names = create_dashboard_views(args.db)
    print(f"[DASHBOARD] created {len(names)} views in {args.db}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
