"""Generate the provisioned Grafana mission-control dashboard.

Run from the repository root:
    python ground/dashboard/build_dashboard.py
"""

from __future__ import annotations

import json
from pathlib import Path

DATASOURCE = {"type": "frser-sqlite-datasource", "uid": "ground-sqlite"}
OUTPUT = Path(__file__).resolve().parent / "dashboards" / "g29-mission-control.json"


def target(sql: str, time_columns: list[str] | None = None) -> dict:
    return {
        "refId": "A",
        "datasource": DATASOURCE,
        "queryType": "table",
        "queryText": sql.strip(),
        "rawQueryText": sql.strip(),
        "timeColumns": time_columns or [],
    }


def stat_panel(
    panel_id: int, title: str, sql: str, grid: dict, unit: str | None = None
) -> dict:
    defaults = {"color": {"mode": "thresholds"}, "thresholds": {"mode": "absolute", "steps": [{"color": "green", "value": None}]}}
    if unit:
        defaults["unit"] = unit
    return {
        "id": panel_id,
        "type": "stat",
        "title": title,
        "datasource": DATASOURCE,
        "gridPos": grid,
        "targets": [target(sql)],
        "fieldConfig": {"defaults": defaults, "overrides": []},
        "options": {
            "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
            "orientation": "auto",
            "textMode": "auto",
            "colorMode": "value",
            "graphMode": "none",
            "justifyMode": "auto",
        },
    }


def table_panel(panel_id: int, title: str, sql: str, grid: dict) -> dict:
    return {
        "id": panel_id,
        "type": "table",
        "title": title,
        "datasource": DATASOURCE,
        "gridPos": grid,
        "targets": [target(sql)],
        "fieldConfig": {
            "defaults": {
                "custom": {
                    "align": "auto",
                    "cellOptions": {"type": "auto"},
                    "inspect": False,
                }
            },
            "overrides": [],
        },
        "options": {"showHeader": True, "cellHeight": "sm", "footer": {"show": False}},
    }


def value_panel(panel_id: int, title: str, sql: str, grid: dict) -> dict:
    return {
        "id": panel_id,
        "type": "table",
        "title": title,
        "datasource": DATASOURCE,
        "gridPos": grid,
        "targets": [target(sql)],
        "fieldConfig": {
            "defaults": {
                "custom": {
                    "align": "left",
                    "cellOptions": {"type": "auto"},
                    "inspect": False,
                }
            },
            "overrides": [],
        },
        "options": {"showHeader": False, "cellHeight": "sm", "footer": {"show": False}},
    }


def timeseries_panel(
    panel_id: int, title: str, sql: str, grid: dict, unit: str | None = None
) -> dict:
    defaults = {
        "custom": {
            "drawStyle": "line",
            "lineInterpolation": "linear",
            "lineWidth": 1,
            "fillOpacity": 8,
            "showPoints": "always",
        }
    }
    if unit:
        defaults["unit"] = unit
    return {
        "id": panel_id,
        "type": "timeseries",
        "title": title,
        "datasource": DATASOURCE,
        "gridPos": grid,
        "targets": [
            target(
                sql,
                time_columns=["time"],
            )
        ],
        "fieldConfig": {"defaults": defaults, "overrides": []},
        "options": {
            "legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
            "tooltip": {"mode": "single", "sort": "none"},
        },
    }


PANELS = [
    stat_panel(
        1,
        "Open incidents",
        "SELECT COUNT(*) AS value FROM v_dashboard_incidents WHERE status <> 'RESOLVED'",
        {"h": 4, "w": 6, "x": 0, "y": 0},
    ),
    stat_panel(
        2,
        "Pending ground jobs",
        "SELECT pending_incident_jobs AS value FROM v_dashboard_status",
        {"h": 4, "w": 6, "x": 6, "y": 0},
    ),
    value_panel(
        3,
        "Latest FSM state",
        "SELECT latest_fsm_state FROM v_dashboard_status",
        {"h": 4, "w": 6, "x": 12, "y": 0},
    ),
    value_panel(
        4,
        "Active bundle",
        "SELECT active_bundle_id FROM v_dashboard_status",
        {"h": 4, "w": 6, "x": 18, "y": 0},
    ),
    timeseries_panel(
        5,
        "Battery voltage (simulated telemetry)",
        """SELECT measurement_time AS time, value
           FROM v_dashboard_telemetry
           WHERE signal = 'Battery_Voltage'
           ORDER BY measurement_time ASC
           LIMIT 1000""",
        {"h": 8, "w": 12, "x": 0, "y": 4},
        unit="mV",
    ),
    timeseries_panel(
        6,
        "Battery temperature (simulated telemetry)",
        """SELECT measurement_time AS time, value
           FROM v_dashboard_telemetry
           WHERE signal = 'Battery_Temp'
           ORDER BY measurement_time ASC
           LIMIT 1000""",
        {"h": 8, "w": 12, "x": 12, "y": 4},
        unit="celsius",
    ),
    table_panel(
        7,
        "Recent telemetry",
        """SELECT measurement_time, sensor_id, signal, value, unit, provenance, quality
           FROM v_dashboard_telemetry
           ORDER BY measurement_time DESC
           LIMIT 100""",
        {"h": 8, "w": 12, "x": 0, "y": 12},
    ),
    table_panel(
        8,
        "Physical sensor probe",
        """SELECT observed_at, sensor_id, status, values_json, errors_json,
                  sample_sequence, incident_id
           FROM v_dashboard_sensor_probe
           ORDER BY observed_at DESC
           LIMIT 100""",
        {"h": 8, "w": 12, "x": 12, "y": 12},
    ),
    table_panel(
        9,
        "FSM timeline",
        """SELECT event_time, fsm_state, state AS event_type, incident_id,
                  sensor_id, physical_fault_id, bundle_id, attempt, reason,
                  probe_status
           FROM v_dashboard_fsm_events
           ORDER BY event_time DESC
           LIMIT 200""",
        {"h": 8, "w": 24, "x": 0, "y": 20},
    ),
    table_panel(
        10,
        "Incidents",
        """SELECT incident_id, scenario_id, sensor_id, physical_fault_id, status,
                  ground_generation, latest_event_type, received_at, resolved_at
           FROM v_dashboard_incidents
           ORDER BY received_at DESC
           LIMIT 100""",
        {"h": 8, "w": 12, "x": 0, "y": 28},
    ),
    table_panel(
        11,
        "Ground agent runs",
        """SELECT recorded_at, status, incident_id, bundle_id, sensor_id,
                  physical_fault_id, provider_mode, sandbox_status,
                  sandbox_passed, sandbox_failed, reason_code
           FROM v_dashboard_agent_runs
           ORDER BY recorded_at DESC
           LIMIT 100""",
        {"h": 8, "w": 12, "x": 12, "y": 28},
    ),
    table_panel(
        12,
        "Recovery bundles and deployment",
        """SELECT bundle_id, incident_id, sensor_id, physical_fault_id, fsm_version,
                  approval_status, approved_by, transfer_status,
                  activation_status, retry_status
           FROM v_dashboard_bundles
           ORDER BY updated_at DESC
           LIMIT 100""",
        {"h": 8, "w": 12, "x": 0, "y": 36},
    ),
    table_panel(
        13,
        "Flight audit chain",
        """SELECT recorded_at, chain_id, seq, event_type, actor, integrity, incident_id
           FROM v_dashboard_audit
           ORDER BY recorded_at DESC
           LIMIT 100""",
        {"h": 8, "w": 12, "x": 12, "y": 36},
    ),
]


DASHBOARD = {
    "uid": "g29-mission-control",
    "title": "G29 Self-Healing Satellite — Mission Control",
    "tags": ["g29", "mission-control", "self-healing"],
    "timezone": "browser",
    "schemaVersion": 39,
    "version": 1,
    "refresh": "2s",
    "time": {"from": "now-24h", "to": "now"},
    "templating": {"list": []},
    "annotations": {"list": []},
    "panels": PANELS,
}


def build() -> dict:
    return DASHBOARD


def main() -> int:
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(
        json.dumps(DASHBOARD, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    print(f"[DASHBOARD] wrote {OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
