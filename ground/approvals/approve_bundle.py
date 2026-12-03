"""Interactive review and signing of one sandbox-passing recovery candidate."""

from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
from pathlib import Path

from ground.approvals.bundle_approval import (
    BundleApprovalError,
    BundleApprovalService,
    PreparedBundle,
)
from ground.approvals.lifecycle import GroundLifecycleAudit
from ground.ingestion.receiver import GroundStore
from shared.audit import AuditLog
from shared.security.keystore import KeyMaterialError, load_signing_key


def _terminal_safe(text: str) -> str:
    """Keep normal formatting while escaping terminal control characters."""
    output = []
    for character in text:
        if character in "\n\t":
            output.append(character)
        elif character.isprintable():
            output.append(character)
        else:
            codepoint = ord(character)
            output.append(
                f"\\x{codepoint:02x}" if codepoint <= 0xFF else f"\\U{codepoint:08x}"
            )
    return "".join(output)


def _present(prepared: PreparedBundle) -> str:
    report = json.loads(prepared.report_bytes)
    rules = json.loads(prepared.rules_bytes)
    incident = prepared.incident_package.to_dict()
    return "\n".join((
        "=== Recovery bundle review ===",
        f"Incident: {prepared.incident_id}",
        f"Scenario: {prepared.scenario_id}",
        f"Sensor/fault: {prepared.sensor_id}/{prepared.physical_fault_id}",
        f"FSM: {prepared.base_fsm_version} -> {prepared.fsm_version}",
        f"Entrypoint: {prepared.recovery_entrypoint}",
        f"Sandbox: {report['status']} image={prepared.image_digest}",
        f"Tests: passed={report['passed']} failed={report['failed']} skipped={report['skipped']}",
        f"Recovery SHA-256: {hashlib.sha256(prepared.source).hexdigest()}",
        f"FSM rules SHA-256: {hashlib.sha256(prepared.rules_bytes).hexdigest()}",
        f"Sandbox report SHA-256: {prepared.test_report_sha256}",
        f"Exact package SHA-256: {prepared.package_sha256}",
        f"Rationale: {_terminal_safe(prepared.rationale)}",
        "",
        "=== Incident evidence (validated contract) ===",
        _terminal_safe(json.dumps(incident, indent=2, ensure_ascii=False, sort_keys=True)),
        "",
        "=== Diagnosis ===",
        _terminal_safe(json.dumps(prepared.diagnosis, indent=2, ensure_ascii=False, sort_keys=True)),
        "",
        "=== FSM rules ===",
        _terminal_safe(json.dumps(rules, indent=2, sort_keys=True)),
        "",
        "=== Recovery source ===",
        _terminal_safe(prepared.source.decode("utf-8")),
        "",
    ))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Review and sign one recovery candidate after a human approval"
    )
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--operator", required=True, help="Audited operator name/ID")
    parser.add_argument(
        "--candidates-root",
        type=Path,
        default=Path("ground/diagnosis/candidates"),
    )
    parser.add_argument(
        "--output-root",
        type=Path,
        default=Path("ground/diagnosis/approved"),
    )
    parser.add_argument(
        "--audit-db",
        type=Path,
        default=Path("ground/storage/operator_audit.sqlite3"),
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=Path("ground/ingestion/received.sqlite3"),
        help="Ground store used by the dashboard lifecycle views",
    )
    parser.add_argument("--secrets", default=None)
    args = parser.parse_args(argv)

    audit = None
    store = None
    try:
        signing_key = load_signing_key(args.secrets)
        audit = AuditLog(args.audit_db, chain_prefix="ground", actor="bundle-approver")
        store = GroundStore(args.db)
        service = BundleApprovalService(
            candidates_root=args.candidates_root,
            output_root=args.output_root,
            signing_key=signing_key,
            audit=GroundLifecycleAudit(audit, store),
        )
        prepared = service.prepare_candidate(args.candidate)
        print(_present(prepared), flush=True)
        expected = f"APPROVE {prepared.bundle_id} {prepared.package_sha256[:12]}"
        typed = input(f"To approve these exact bytes, type: {expected}\n> ").strip()
        result = service.approve_prepared(
            prepared,
            approved_by=args.operator,
            confirm=lambda _prepared: typed == expected,
        )
        if result.status != "APPROVED_SIGNED":
            print("[APPROVAL] Rejected; no signed bundle was created.", flush=True)
            return 1
        print(
            f"[APPROVAL] Signed bundle={result.bundle_id} "
            f"manifest={result.directory / 'manifest.json'} "
            f"audit_entry={result.audit_entry_uid or 'recorded'}",
            flush=True,
        )
        return 0
    except (BundleApprovalError, KeyMaterialError, OSError, EOFError, sqlite3.Error) as exc:
        reason = getattr(exc, "reason", type(exc).__name__)
        print(f"[APPROVAL] BLOCKED {reason}", file=sys.stderr, flush=True)
        return 2
    finally:
        if audit is not None:
            audit.close()
        if store is not None:
            store.db.close()


if __name__ == "__main__":
    raise SystemExit(main())
