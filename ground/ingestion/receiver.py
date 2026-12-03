"""Ground receiver: idempotent telemetry and flight-event ingestion.

POST bodies must be AES-256-GCM sealed envelopes from the Pi (REQ-SEC-01); responses are
sealed too. Transport is still plain HTTP underneath, so bind to a trusted network only.
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ground.storage.audit_store import GroundAuditStore
from ground.storage.dashboard_views import create_dashboard_views
from shared.protocol import INCIDENT_EVENTS, IncidentPackage, incident_event_uid
from shared.security import KeyMaterialError, SecurityError, open_channel

MAX_EVENT_MESSAGE_BYTES = 1_000_000
_SAFE_INCIDENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_AGENT_INCIDENT_STATUS = {
    "READY_FOR_REVIEW": "CANDIDATE_READY",
    "REJECTED_SANDBOX": "SANDBOX_REJECTED",
    "NO_CANDIDATE": "NO_CANDIDATE",
    "GENERATION_FAILED": "AGENT_FAILED",
    "BLOCKED": "AGENT_BLOCKED",
    "ARTIFACT_COLLISION": "AGENT_FAILED",
    "ARTIFACT_PATH_REJECTED": "AGENT_FAILED",
    "WORKER_ERROR": "AGENT_FAILED",
}


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class GroundStore:
    def __init__(self, filename: Path):
        filename.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.db = sqlite3.connect(str(filename), check_same_thread=False, timeout=15)
        self.db.execute("PRAGMA journal_mode=WAL")
        with self.db:
            self.db.execute("""CREATE TABLE IF NOT EXISTS telemetry (
                sample_id TEXT PRIMARY KEY, received_at TEXT NOT NULL, payload TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS events (
                event_uid TEXT PRIMARY KEY, received_at TEXT NOT NULL,
                event_time TEXT NOT NULL, state TEXT NOT NULL, message TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY, scenario_id TEXT NOT NULL,
                latest_event_type TEXT NOT NULL, ground_generation INTEGER NOT NULL,
                status TEXT NOT NULL, received_at TEXT NOT NULL, package TEXT NOT NULL,
                resolved_at TEXT)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS incident_events (
                event_uid TEXT PRIMARY KEY, incident_id TEXT NOT NULL,
                event_type TEXT NOT NULL, ground_generation INTEGER NOT NULL,
                received_at TEXT NOT NULL, package TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS incident_jobs (
                event_uid TEXT PRIMARY KEY, incident_id TEXT NOT NULL,
                event_type TEXT NOT NULL, status TEXT NOT NULL,
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                package TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS agent_runs (
                event_uid TEXT PRIMARY KEY, incident_id TEXT NOT NULL,
                bundle_id TEXT, status TEXT NOT NULL, reason_code TEXT,
                sensor_id TEXT, physical_fault_id TEXT,
                provider_mode TEXT, provider_model TEXT,
                sandbox_status TEXT, sandbox_passed INTEGER, sandbox_failed INTEGER,
                sandbox_skipped INTEGER, sandbox_image_digest TEXT, sandbox_report TEXT,
                candidate_path TEXT, recorded_at TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS recovery_bundles (
                bundle_id TEXT PRIMARY KEY, incident_id TEXT NOT NULL,
                scenario_id TEXT, sensor_id TEXT, physical_fault_id TEXT,
                base_fsm_version TEXT, fsm_version TEXT,
                recovery_sha256 TEXT, package_sha256 TEXT,
                approval_status TEXT NOT NULL DEFAULT 'UNKNOWN',
                approved_by TEXT, approved_at TEXT,
                transfer_status TEXT, transferred_at TEXT,
                tailscale_host TEXT, remote_archive TEXT,
                activation_status TEXT, activated_at TEXT, activation_target TEXT,
                retry_status TEXT, updated_at TEXT NOT NULL)""")
            incident_columns = {
                row[1] for row in self.db.execute("PRAGMA table_info(incidents)")
            }
            if "resolved_at" not in incident_columns:
                self.db.execute("ALTER TABLE incidents ADD COLUMN resolved_at TEXT")
        create_dashboard_views(self.db)

    def ingest(self, records: list[dict]) -> list[str]:
        ids = []
        with self.lock, self.db:
            for rec in records:
                if not isinstance(rec, dict) or not isinstance(rec.get('sample_id'), str) or not rec['sample_id']:
                    raise ValueError('Each record must contain a non-empty sample_id')
                if len(rec['sample_id']) > 250:
                    raise ValueError('sample_id too long')
                from shared.protocol import TelemetryRecord
                TelemetryRecord.from_dict(rec)
                self.db.execute(
                    'INSERT OR IGNORE INTO telemetry (sample_id, received_at, payload) VALUES (?,?,?)',
                    (rec['sample_id'], utc_now(), json.dumps(rec, separators=(',', ':'), sort_keys=True)),
                )
                ids.append(rec['sample_id'])
        return ids

    def ingest_events(self, events: list[dict]) -> list[str]:
        validated = []
        for event in events:
            if not isinstance(event, dict):
                raise ValueError('Each event must be an object')
            for field, max_length in [('event_uid', 64), ('event_time', 64),
                                      ('state', 64)]:
                val = event.get(field)
                if not isinstance(val, str) or not val or len(val) > max_length:
                    raise ValueError(f'Invalid event field: {field}')
            message = event.get("message")
            if not isinstance(message, str) or not message:
                raise ValueError("Invalid event field: message")
            if len(message.encode("utf-8")) > MAX_EVENT_MESSAGE_BYTES:
                raise ValueError("Event message exceeds the size limit")
            package = None
            generation = None
            if event["state"] in INCIDENT_EVENTS:
                try:
                    package = IncidentPackage.from_dict(json.loads(message))
                except (ValueError, TypeError, json.JSONDecodeError, RecursionError) as exc:
                    raise ValueError("Malformed NO_SOLUTION incident package") from exc
                if package.event_type != event["state"] or package.created_at != event["event_time"]:
                    raise ValueError("Incident package metadata does not match its event row")
                generation_refs = [
                    ref for ref in package.evidence_refs
                    if ref.startswith("ground_generation:")
                ]
                if len(generation_refs) != 1:
                    raise ValueError("Incident package must include one ground_generation reference")
                try:
                    raw_generation = generation_refs[0].split(":", 1)[1]
                    generation = int(raw_generation)
                except ValueError as exc:
                    raise ValueError("Invalid incident ground_generation reference") from exc
                if str(generation) != raw_generation:
                    raise ValueError("Incident ground_generation reference is not canonical")
                if incident_event_uid(package, ground_generation=generation) != event["event_uid"]:
                    raise ValueError("Incident event_uid does not match its incident generation")
            validated.append((event, package, generation))

        ids = []
        with self.lock, self.db:
            for event, package, generation in validated:
                existing = self.db.execute(
                    "SELECT event_time, state, message FROM events WHERE event_uid=?",
                    (event["event_uid"],),
                ).fetchone()
                if existing is not None and package is not None:
                    if existing != (
                        event["event_time"], event["state"], event["message"]
                    ):
                        raise ValueError("Incident event_uid was reused with different content")
                    ids.append(event["event_uid"])
                    continue
                cursor = self.db.execute(
                    """INSERT OR IGNORE INTO events
                       (event_uid, received_at, event_time, state, message)
                       VALUES (?, ?, ?, ?, ?)""",
                    (event['event_uid'], utc_now(), event['event_time'],
                     event['state'], event['message']),
                )
                if package is not None and cursor.rowcount == 1:
                    package_json = json.dumps(
                        package.to_dict(),
                        allow_nan=False,
                        separators=(",", ":"),
                        sort_keys=True,
                    )
                    received_at = utc_now()
                    self.db.execute(
                        """INSERT INTO incident_events
                           (event_uid, incident_id, event_type, ground_generation,
                            received_at, package)
                           VALUES (?, ?, ?, ?, ?, ?)""",
                        (
                            event["event_uid"], package.incident_id, package.event_type,
                            generation, received_at, package_json,
                        ),
                    )
                    self.db.execute(
                        """INSERT INTO incidents
                           (incident_id, scenario_id, latest_event_type, ground_generation,
                            status, received_at, package, resolved_at)
                           VALUES (?, ?, ?, ?, 'UNRESOLVED', ?, ?, NULL)
                           ON CONFLICT(incident_id) DO UPDATE SET
                             scenario_id=excluded.scenario_id,
                             latest_event_type=excluded.latest_event_type,
                             ground_generation=excluded.ground_generation,
                             status='UNRESOLVED',
                             received_at=excluded.received_at,
                             package=excluded.package,
                             resolved_at=NULL
                           WHERE excluded.ground_generation >= incidents.ground_generation""",
                        (
                            package.incident_id, package.scenario_id, package.event_type,
                            generation, received_at, package_json,
                        ),
                    )
                    self.db.execute(
                        """INSERT OR IGNORE INTO incident_jobs
                           (event_uid, incident_id, event_type, status, created_at,
                            updated_at, package)
                           VALUES (?, ?, ?, 'PENDING', ?, ?, ?)""",
                        (
                            event["event_uid"], package.incident_id, package.event_type,
                            received_at, received_at, package_json,
                        ),
                    )
                elif package is None and cursor.rowcount == 1:
                    if event["state"] in {"FIX_VERIFIED", "FIX_NOT_NEEDED"}:
                        self._close_incident_from_event_locked(
                            event["message"], event["event_time"]
                        )
                ids.append(event["event_uid"])
        return ids

    def _close_incident_from_event_locked(self, message: str, event_time: str) -> None:
        """Close the matching incident when a verified fix event arrives."""
        try:
            details = json.loads(message)
        except (json.JSONDecodeError, RecursionError):
            return
        if not isinstance(details, dict):
            return
        incident_id = details.get("incident_id")
        if (
            not isinstance(incident_id, str)
            or not _SAFE_INCIDENT_ID_RE.fullmatch(incident_id)
        ):
            return
        self._set_incident_status_locked(
            incident_id, "RESOLVED", resolved_at=event_time
        )

    def _set_incident_status_locked(
        self,
        incident_id: str,
        status: str,
        *,
        resolved_at: str | None = None,
    ) -> bool:
        """Update one incident without downgrading an already resolved incident."""
        row = self.db.execute(
            "SELECT status FROM incidents WHERE incident_id=?", (incident_id,)
        ).fetchone()
        if row is None:
            return False
        if row[0] == "RESOLVED" and status != "UNRESOLVED":
            return False
        next_resolved_at = resolved_at if status == "RESOLVED" else None
        self.db.execute(
            "UPDATE incidents SET status=?, resolved_at=? WHERE incident_id=?",
            (status, next_resolved_at, incident_id),
        )
        return True

    def count(self):
        with self.lock:
            return self.db.execute('SELECT COUNT(*) FROM telemetry').fetchone()[0]

    def count_events(self):
        with self.lock:
            return self.db.execute('SELECT COUNT(*) FROM events').fetchone()[0]

    def count_incidents(self):
        with self.lock:
            return self.db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]

    def count_pending_incident_jobs(self):
        with self.lock:
            return self.db.execute(
                "SELECT COUNT(*) FROM incident_jobs WHERE status='PENDING'"
            ).fetchone()[0]

    def pending_incident_jobs(self, limit: int = 20) -> list[dict]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("limit must be an integer in [1, 100]")
        with self.lock:
            rows = self.db.execute(
                """SELECT event_uid, incident_id, event_type, created_at, package
                   FROM incident_jobs WHERE status='PENDING'
                   ORDER BY created_at, event_uid LIMIT ?""",
                (limit,),
            ).fetchall()
        return [
            {
                "event_uid": row[0],
                "incident_id": row[1],
                "event_type": row[2],
                "created_at": row[3],
                "package": json.loads(row[4]),
            }
            for row in rows
        ]

    def claim_incident_job(self, event_uid: str) -> bool:
        with self.lock, self.db:
            cursor = self.db.execute(
                """UPDATE incident_jobs SET status='PROCESSING', updated_at=?
                   WHERE event_uid=? AND status='PENDING'""",
                (utc_now(), event_uid),
            )
            return cursor.rowcount == 1

    def finish_incident_job(self, event_uid: str, *, success: bool) -> bool:
        if type(success) is not bool:
            raise ValueError("success must be a boolean")
        status = "DONE" if success else "FAILED"
        with self.lock, self.db:
            cursor = self.db.execute(
                """UPDATE incident_jobs SET status=?, updated_at=?
                   WHERE event_uid=? AND status='PROCESSING'""",
                (status, utc_now(), event_uid),
            )
            return cursor.rowcount == 1

    def record_agent_run(
        self,
        *,
        event_uid: str,
        incident_id: str,
        status: str,
        bundle_id: str | None = None,
        reason_code: str | None = None,
        sensor_id: str | None = None,
        physical_fault_id: str | None = None,
        provider_mode: str | None = None,
        provider_model: str | None = None,
        sandbox_report: dict | None = None,
        candidate_path: str | None = None,
    ) -> None:
        """Persist one agent disposition for Grafana read models."""
        report = sandbox_report if isinstance(sandbox_report, dict) else None
        report_json = None
        if report is not None:
            try:
                report_json = json.dumps(
                    report,
                    allow_nan=False,
                    separators=(",", ":"),
                    sort_keys=True,
                )
            except (TypeError, ValueError):
                report_json = None
        sandbox_status = report.get("status") if report else None
        sandbox_passed = report.get("passed") if report else None
        sandbox_failed = report.get("failed") if report else None
        sandbox_skipped = report.get("skipped") if report else None
        sandbox_image_digest = report.get("image_digest") if report else None
        if type(sandbox_passed) is not int:
            sandbox_passed = None
        if type(sandbox_failed) is not int:
            sandbox_failed = None
        if type(sandbox_skipped) is not int:
            sandbox_skipped = None
        if not isinstance(sandbox_status, str):
            sandbox_status = None
        if not isinstance(sandbox_image_digest, str):
            sandbox_image_digest = None
        now = utc_now()
        with self.lock, self.db:
            self.db.execute(
                """INSERT INTO agent_runs
                   (event_uid, incident_id, bundle_id, status, reason_code,
                    sensor_id, physical_fault_id, provider_mode, provider_model,
                    sandbox_status, sandbox_passed, sandbox_failed, sandbox_skipped,
                    sandbox_image_digest, sandbox_report, candidate_path, recorded_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(event_uid) DO UPDATE SET
                     bundle_id=excluded.bundle_id,
                     status=excluded.status,
                     reason_code=excluded.reason_code,
                     sensor_id=excluded.sensor_id,
                     physical_fault_id=excluded.physical_fault_id,
                     provider_mode=excluded.provider_mode,
                     provider_model=excluded.provider_model,
                     sandbox_status=excluded.sandbox_status,
                     sandbox_passed=excluded.sandbox_passed,
                     sandbox_failed=excluded.sandbox_failed,
                     sandbox_skipped=excluded.sandbox_skipped,
                     sandbox_image_digest=excluded.sandbox_image_digest,
                     sandbox_report=excluded.sandbox_report,
                     candidate_path=excluded.candidate_path,
                     recorded_at=excluded.recorded_at""",
                (
                    event_uid, incident_id, bundle_id, status, reason_code,
                    sensor_id, physical_fault_id, provider_mode, provider_model,
                    sandbox_status, sandbox_passed, sandbox_failed, sandbox_skipped,
                    sandbox_image_digest, report_json, candidate_path, now,
                ),
            )
            incident_status = _AGENT_INCIDENT_STATUS.get(status)
            if incident_status is not None:
                self._set_incident_status_locked(incident_id, incident_status)

    def record_bundle_approval(
        self,
        *,
        bundle_id: str,
        incident_id: str,
        approval_status: str,
        scenario_id: str | None = None,
        sensor_id: str | None = None,
        physical_fault_id: str | None = None,
        base_fsm_version: str | None = None,
        fsm_version: str | None = None,
        recovery_sha256: str | None = None,
        package_sha256: str | None = None,
        approved_by: str | None = None,
        approved_at: str | None = None,
    ) -> None:
        """Persist the human approval/rejection decision for one bundle."""
        now = utc_now()
        with self.lock, self.db:
            self.db.execute(
                """INSERT INTO recovery_bundles
                   (bundle_id, incident_id, scenario_id, sensor_id, physical_fault_id,
                    base_fsm_version, fsm_version, recovery_sha256, package_sha256,
                    approval_status, approved_by, approved_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(bundle_id) DO UPDATE SET
                     incident_id=excluded.incident_id,
                     scenario_id=COALESCE(excluded.scenario_id, scenario_id),
                     sensor_id=COALESCE(excluded.sensor_id, sensor_id),
                     physical_fault_id=COALESCE(excluded.physical_fault_id, physical_fault_id),
                     base_fsm_version=COALESCE(excluded.base_fsm_version, base_fsm_version),
                     fsm_version=COALESCE(excluded.fsm_version, fsm_version),
                     recovery_sha256=COALESCE(excluded.recovery_sha256, recovery_sha256),
                     package_sha256=COALESCE(excluded.package_sha256, package_sha256),
                     approval_status=excluded.approval_status,
                     approved_by=excluded.approved_by,
                     approved_at=excluded.approved_at,
                     updated_at=excluded.updated_at""",
                (
                    bundle_id, incident_id, scenario_id, sensor_id, physical_fault_id,
                    base_fsm_version, fsm_version, recovery_sha256, package_sha256,
                    approval_status, approved_by, approved_at, now,
                ),
            )
            self._set_incident_status_locked(
                incident_id,
                "APPROVED" if approval_status == "APPROVED_SIGNED" else "REJECTED",
            )

    def record_bundle_transfer(
        self,
        *,
        bundle_id: str,
        incident_id: str,
        transfer_status: str = "TRANSFERRED",
        scenario_id: str | None = None,
        sensor_id: str | None = None,
        physical_fault_id: str | None = None,
        base_fsm_version: str | None = None,
        fsm_version: str | None = None,
        package_sha256: str | None = None,
        tailscale_host: str | None = None,
        remote_archive: str | None = None,
        transferred_at: str | None = None,
    ) -> None:
        """Persist the file-only SCP transfer result for one bundle."""
        now = utc_now()
        with self.lock, self.db:
            self.db.execute(
                """INSERT INTO recovery_bundles
                   (bundle_id, incident_id, scenario_id, sensor_id, physical_fault_id,
                    base_fsm_version, fsm_version, package_sha256, approval_status,
                    transfer_status, transferred_at, tailscale_host, remote_archive,
                    updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'UNKNOWN', ?, ?, ?, ?, ?)
                   ON CONFLICT(bundle_id) DO UPDATE SET
                     scenario_id=COALESCE(excluded.scenario_id, scenario_id),
                     sensor_id=COALESCE(excluded.sensor_id, sensor_id),
                     physical_fault_id=COALESCE(excluded.physical_fault_id, physical_fault_id),
                     base_fsm_version=COALESCE(excluded.base_fsm_version, base_fsm_version),
                     fsm_version=COALESCE(excluded.fsm_version, fsm_version),
                     package_sha256=COALESCE(excluded.package_sha256, package_sha256),
                     transfer_status=excluded.transfer_status,
                     transferred_at=excluded.transferred_at,
                     tailscale_host=excluded.tailscale_host,
                     remote_archive=excluded.remote_archive,
                     updated_at=excluded.updated_at""",
                (
                    bundle_id, incident_id, scenario_id, sensor_id, physical_fault_id,
                    base_fsm_version, fsm_version, package_sha256, transfer_status,
                    transferred_at or now, tailscale_host, remote_archive, now,
                ),
            )
            self._set_incident_status_locked(incident_id, "TRANSFERRED")

    def record_bundle_activation(
        self,
        *,
        bundle_id: str,
        activation_status: str,
        activated_at: str | None = None,
        activation_target: str | None = None,
        retry_status: str | None = None,
    ) -> bool:
        """Persist an edge activation/retry outcome for an already-known bundle."""
        now = utc_now()
        with self.lock, self.db:
            cursor = self.db.execute(
                """UPDATE recovery_bundles
                   SET activation_status=?, activated_at=?, activation_target=?,
                       retry_status=COALESCE(?, retry_status), updated_at=?
                   WHERE bundle_id=?""",
                (
                    activation_status, activated_at or now, activation_target,
                    retry_status, now, bundle_id,
                ),
            )
            if cursor.rowcount != 1:
                return False
            row = self.db.execute(
                "SELECT incident_id FROM recovery_bundles WHERE bundle_id=?",
                (bundle_id,),
            ).fetchone()
            if row is not None:
                self._set_incident_status_locked(row[0], "ACTIVATED")
            return True

    def record_bundle_retry(self, *, bundle_id: str, retry_status: str) -> bool:
        """Persist the post-activation retry outcome for one bundle."""
        with self.lock, self.db:
            cursor = self.db.execute(
                "UPDATE recovery_bundles SET retry_status=?, updated_at=? WHERE bundle_id=?",
                (retry_status, utc_now(), bundle_id),
            )
            if cursor.rowcount != 1:
                return False
            if retry_status in {"FIX_VERIFIED", "RECOVERY_SUCCEEDED"}:
                row = self.db.execute(
                    "SELECT incident_id FROM recovery_bundles WHERE bundle_id=?",
                    (bundle_id,),
                ).fetchone()
                if row is not None:
                    self._set_incident_status_locked(
                        row[0], "RESOLVED", resolved_at=utc_now()
                    )
            return True


def main():
    parser = argparse.ArgumentParser(description='Ground control telemetry/event receiver')
    parser.add_argument('--host', default='127.0.0.1', help='Bind on a trusted network only')
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--db', type=Path, default=Path('ground/ingestion/received.sqlite3'))
    parser.add_argument('--secrets', default=None, help='Key directory (default $G29_SECRETS_DIR or ~/.g29_secrets)')
    args = parser.parse_args()
    try:
        channel = open_channel('ground-station-http', secrets=args.secrets)
    except KeyMaterialError as exc:
        print(f'[GROUND] SECURITY key material unavailable: {exc}', flush=True)
        return 2
    store = GroundStore(args.db)
    audit_store = GroundAuditStore(args.db)

    class Handler(BaseHTTPRequestHandler):
        def reply(self, status: int, data: dict, sealed: bool = False):
            payload = (channel.seal_json(f'http:{self.path}#ack', data) if sealed
                       else json.dumps(data).encode('utf-8'))
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):
            if self.path == '/status':
                self.reply(200, {'received_records': store.count(),
                                 'received_events': store.count_events(),
                                 'received_incidents': store.count_incidents(),
                                 'pending_incident_jobs': store.count_pending_incident_jobs(),
                                 'received_audit_entries': audit_store.count(),
                                 'audit_chains': {c: audit_store.verify_chain(c)['ok']
                                                  for c in audit_store.chains()}})
            else:
                self.reply(404, {'error': 'Unknown endpoint'})

        def do_POST(self):
            if self.path not in ('/ingest', '/ingest-events', '/ingest-audit'):
                self.reply(404, {'error': 'Unknown endpoint'})
                return
            try:
                length = int(self.headers.get('Content-Length', '0'))
                if not 0 < length <= 2_000_000:
                    raise ValueError('Request length invalid')
                try:
                    payload = channel.open_json(f'http:{self.path}', self.rfile.read(length))
                except SecurityError as exc:
                    print(f'[GROUND] SECURITY REJECT path={self.path} reason={exc.reason}', flush=True)
                    self.reply(403, {'error': exc.reason})
                    return
                if not isinstance(payload, dict):
                    raise ValueError('Request must be a JSON object')
                if self.path == '/ingest':
                    records = payload.get('records')
                    if not isinstance(records, list) or not 0 < len(records) <= 100:
                        raise ValueError('Expected 1 to 100 records')
                    ids = store.ingest(records)
                    print(f'[GROUND] Accepted telemetry={len(ids)} total_unique={store.count()}', flush=True)
                    self.reply(200, {'acknowledged_ids': ids}, sealed=True)
                elif self.path == '/ingest-audit':
                    entries = payload.get('entries')
                    if not isinstance(entries, list) or not 0 < len(entries) <= 100:
                        raise ValueError('Expected 1 to 100 audit entries')
                    ids = audit_store.ingest(entries)
                    while audit_store.alerts:
                        print(f'[GROUND] AUDIT INTEGRITY ALERT {audit_store.alerts.pop(0)}', flush=True)
                    print(f'[GROUND] Accepted audit={len(ids)} total_unique={audit_store.count()}', flush=True)
                    self.reply(200, {'acknowledged_entry_uids': ids}, sealed=True)
                else:
                    events = payload.get('events')
                    if not isinstance(events, list) or not 0 < len(events) <= 100:
                        raise ValueError('Expected 1 to 100 events')
                    ids = store.ingest_events(events)
                    print(f'[GROUND] Accepted events={len(ids)} total_unique={store.count_events()}', flush=True)
                    self.reply(200, {'acknowledged_event_uids': ids}, sealed=True)
            except (ValueError, TypeError, KeyError) as exc:
                self.reply(400, {'error': str(exc)})

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f'[GROUND] Listening on http://{args.host}:{args.port}; SQLite: {args.db}', flush=True)
    try:
        server.serve_forever(poll_interval=0.3)
    except KeyboardInterrupt:
        print('\n[GROUND] Stopped', flush=True)
    finally:
        server.server_close()
        store.db.close()


if __name__ == '__main__':
    raise SystemExit(main())
