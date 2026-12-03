import hashlib
import json
import subprocess
import tarfile
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from flight.fsm.bundle_installer import BundleInstaller
from flight.fsm.policy import FSMPolicy, RecoveryRule
from ground.approvals.bundle_approval import (
    BundleApprovalError,
    BundleApprovalService,
)
from ground.approvals.lifecycle import GroundLifecycleAudit
from ground.approvals.scp_transfer import (
    BundleTransferError,
    transfer_approved_bundle,
)
from shared.protocol import IncidentPackage, RecoveryBundleManifest
from shared.security.signing import verify_document


class AuditStub:
    def __init__(self):
        self.entries = []

    def append(self, event_type, details):
        entry = {"entry_uid": f"audit-{len(self.entries) + 1}"}
        self.entries.append((event_type, dict(details)))
        return entry


def build_candidate(root: Path):
    incident_id = "incident-approval-1"
    scenario_id = "scenario-approval-1"
    bundle_id = "bundle-approval-1"
    sensor_id = "ina219"
    fault_id = "power_down"
    base = FSMPolicy(version="fsm-base")
    rule = RecoveryRule(
        sensor_id=sensor_id,
        physical_fault_id=fault_id,
        bundle_id=bundle_id,
        recovery_entrypoint=f"recovery/{sensor_id}/recover.py",
        max_attempts=3,
        verify_samples=3,
        execution_timeout_seconds=2.0,
        verification_timeout_seconds=5.0,
    )
    policy = base.with_rule(rule, version="fsm-target")
    rules_bytes = policy.to_json().encode()
    source = (
        b"def recover(context, sensor_adapter):\n"
        b"    snapshot = context['pre_fault_snapshot']\n"
        b"    sensor_id = context['sensor_id']\n"
        b"    register = snapshot['register']\n"
        b"    original = snapshot['original_value']\n"
        b"    current = sensor_adapter.read_register(sensor_id, register)\n"
        b"    if current != original:\n"
        b"        sensor_adapter.write_register(sensor_id, register, original)\n"
        b"    return {'status': 'COMPLETED'}\n"
    )
    report_bytes = json.dumps({
        "status": "PASS",
        "sandbox_profile": sensor_id,
        "image_digest": f"sha256:{'a' * 64}",
        "recovery_sha256": hashlib.sha256(source).hexdigest(),
        "fsm_rules_sha256": hashlib.sha256(rules_bytes).hexdigest(),
        "passed": 4,
        "failed": 0,
        "skipped": 0,
    }, separators=(",", ":"), sort_keys=True).encode()
    incident_package = IncidentPackage(
        incident_id=incident_id,
        scenario_id=scenario_id,
        event_type="NO_SOLUTION",
        reason="NO_INSTALLED_FIX",
        created_at="2026-12-02T10:00:00Z",
        sensor_id=sensor_id,
        signal="Battery_Voltage",
        simulated_fault="voltage_stuck",
        physical_fault_id=fault_id,
        fsm_version=base.version,
        attempt_count=0,
    )
    incident_bytes = json.dumps(
        incident_package.to_dict(),
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode()
    diagnosis = {
        "incident_id": incident_id,
        "scenario_id": scenario_id,
        "sensor_id": sensor_id,
        "expert_profile": sensor_id,
        "deployment_permitted": False,
        "diagnosis": {
            "status": "READY_FOR_SANDBOX",
            "physical_fault_id": fault_id,
        },
        "timeline": [],
        "evidence_issues": [],
        "deployment_permitted": False,
    }
    diagnosis_bytes = json.dumps(
        diagnosis,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode()
    candidate_dir = root / incident_id / bundle_id
    recovery_path = candidate_dir / "recovery" / sensor_id / "recover.py"
    recovery_path.parent.mkdir(parents=True)
    recovery_path.write_bytes(source)
    (candidate_dir / "fsm_rules.json").write_bytes(rules_bytes)
    (candidate_dir / "test_report.json").write_bytes(report_bytes)
    metadata = {
        "status": "READY_FOR_REVIEW",
        "approval_status": "PENDING_OPERATOR_REVIEW",
        "incident_id": incident_id,
        "scenario_id": scenario_id,
        "bundle_id": bundle_id,
        "sensor_id": sensor_id,
        "physical_fault_id": fault_id,
        "base_fsm_version": base.version,
        "fsm_version": policy.version,
        "provider_mode": "fixture",
        "created_at": "2026-12-02T10:00:00Z",
        "rationale": "Restore captured register state.",
        "incident_evidence_sha256": hashlib.sha256(incident_bytes).hexdigest(),
        "diagnosis_sha256": hashlib.sha256(diagnosis_bytes).hexdigest(),
    }
    (candidate_dir / "candidate.json").write_text(json.dumps(metadata), encoding="utf-8")
    (candidate_dir / "incident.json").write_bytes(incident_bytes)
    (candidate_dir / "diagnosis.json").write_bytes(diagnosis_bytes)
    return candidate_dir, metadata, source, rules_bytes, report_bytes, incident_package


def test_human_approval_signs_exact_sandbox_passed_bundle(tmp_path):
    candidates_root = tmp_path / "candidates"
    candidate, metadata, source, rules_bytes, report_bytes, incident_package = build_candidate(
        candidates_root
    )
    output_root = tmp_path / "approved"
    key = Ed25519PrivateKey.generate()
    audit = AuditStub()
    service = BundleApprovalService(
        candidates_root=candidates_root,
        output_root=output_root,
        signing_key=key,
        audit=audit,
        clock=lambda: datetime(2026, 12, 2, 10, 1, tzinfo=timezone.utc),
    )
    approved_summary = {}

    def confirm(prepared):
        approved_summary.update(prepared.review_summary)
        assert prepared.source == source
        assert prepared.rules_bytes == rules_bytes
        assert prepared.report_bytes == report_bytes
        assert prepared.incident_package == incident_package
        assert prepared.diagnosis["diagnosis"]["status"] == "READY_FOR_SANDBOX"
        return True

    result = service.approve_candidate(
        candidate,
        approved_by="operator-jay",
        confirm=confirm,
    )

    assert result.status == "APPROVED_SIGNED"
    assert result.directory == output_root / metadata["incident_id"] / metadata["bundle_id"]
    assert sorted(path.name for path in result.directory.iterdir()) == [
        "bundle.tar.gz", "manifest.json"
    ]
    manifest = json.loads((result.directory / "manifest.json").read_text())
    body = verify_document(manifest, key.public_key())
    parsed = RecoveryBundleManifest.from_dict(body)
    archive_path = result.directory / "bundle.tar.gz"
    assert parsed.package_sha256 == hashlib.sha256(archive_path.read_bytes()).hexdigest()
    assert parsed.approved_by == "operator-jay"
    assert parsed.incident_id == metadata["incident_id"]
    assert approved_summary["package_sha256"] == parsed.package_sha256
    assert audit.entries[0][0] == "RECOVERY_BUNDLE_APPROVED"
    assert result.audit_entry_uid == "audit-1"

    with tarfile.open(archive_path, "r:gz") as archive:
        assert set(archive.getnames()) == {
            "fsm_rules.json",
            "test_report.json",
            "recovery/ina219/recover.py",
        }
        assert archive.extractfile("recovery/ina219/recover.py").read() == source
    installer = BundleInstaller(tmp_path / "edge", key.public_key())
    verified = installer.install(
        archive_path,
        manifest,
        FSMPolicy(version=metadata["base_fsm_version"]),
        expected_incident_id=metadata["incident_id"],
    )
    assert verified.manifest.bundle_id == result.bundle_id
    assert verified.active_pointer["package_sha256"] == parsed.package_sha256


def test_rejection_creates_no_signed_or_transferable_artifact(tmp_path):
    candidates_root = tmp_path / "candidates"
    candidate, metadata, *_ = build_candidate(candidates_root)
    audit = AuditStub()
    service = BundleApprovalService(
        candidates_root=candidates_root,
        output_root=tmp_path / "approved",
        signing_key=Ed25519PrivateKey.generate(),
        audit=audit,
    )

    result = service.approve_candidate(
        candidate,
        approved_by="operator-jay",
        confirm=lambda _prepared: False,
    )

    assert result.status == "REJECTED"
    assert result.directory is None
    assert not (tmp_path / "approved" / metadata["incident_id"]).exists()
    assert audit.entries[0][0] == "RECOVERY_BUNDLE_REJECTED"


def test_approval_revalidates_prepared_bytes_and_requires_confirmation(tmp_path):
    candidates_root = tmp_path / "candidates"
    candidate, _metadata, *_ = build_candidate(candidates_root)
    service = BundleApprovalService(
        candidates_root=candidates_root,
        output_root=tmp_path / "approved",
        signing_key=Ed25519PrivateKey.generate(),
        audit=AuditStub(),
    )
    prepared = service.prepare_candidate(candidate)
    tampered = replace(prepared, source=prepared.source.replace(b"COMPLETED", b"FAILED"))

    with pytest.raises(BundleApprovalError) as error:
        service.approve_prepared(
            tampered,
            approved_by="operator-jay",
            confirm=lambda _prepared: True,
        )
    assert error.value.reason == "PREPARED_BUNDLE_CONTENT_MISMATCH"
    with pytest.raises(BundleApprovalError) as error:
        service.approve_prepared(
            prepared,
            approved_by="operator-jay",
            confirm=None,
        )
    assert error.value.reason == "EXPLICIT_HUMAN_CONFIRMATION_REQUIRED"


def test_only_passed_candidate_artifact_is_eligible_for_approval(tmp_path):
    candidates_root = tmp_path / "candidates"
    candidate, _metadata, *_ = build_candidate(candidates_root)
    metadata = json.loads((candidate / "candidate.json").read_text())
    metadata["status"] = "REJECTED_SANDBOX"
    metadata["approval_status"] = "NOT_ELIGIBLE"
    (candidate / "candidate.json").write_text(json.dumps(metadata), encoding="utf-8")
    service = BundleApprovalService(
        candidates_root=candidates_root,
        output_root=tmp_path / "approved",
        signing_key=Ed25519PrivateKey.generate(),
        audit=AuditStub(),
    )

    with pytest.raises(BundleApprovalError) as error:
        service.prepare_candidate(candidate)
    assert error.value.reason == "CANDIDATE_NOT_REVIEWABLE"


def test_report_hash_mismatch_cannot_be_approved(tmp_path):
    candidates_root = tmp_path / "candidates"
    candidate, _metadata, *_ = build_candidate(candidates_root)
    report_path = candidate / "test_report.json"
    report = json.loads(report_path.read_text())
    report["recovery_sha256"] = "0" * 64
    report_path.write_text(json.dumps(report), encoding="utf-8")
    service = BundleApprovalService(
        candidates_root=candidates_root,
        output_root=tmp_path / "approved",
        signing_key=Ed25519PrivateKey.generate(),
        audit=AuditStub(),
    )

    with pytest.raises(BundleApprovalError) as error:
        service.prepare_candidate(candidate)
    assert error.value.reason == "SANDBOX_REPORT_INVALID"


def approved_bundle(tmp_path):
    candidates_root = tmp_path / "candidates"
    candidate, metadata, *_ = build_candidate(candidates_root)
    key = Ed25519PrivateKey.generate()
    service = BundleApprovalService(
        candidates_root=candidates_root,
        output_root=tmp_path / "approved",
        signing_key=key,
        audit=AuditStub(),
    )
    result = service.approve_candidate(
        candidate,
        approved_by="operator-jay",
        confirm=lambda _prepared: True,
    )
    return result.directory, key


def test_scp_transfers_only_the_verified_archive_and_manifest_to_fixed_tailnet_stage(
    tmp_path, monkeypatch
):
    bundle_dir, key = approved_bundle(tmp_path)
    commands = []

    def fake_run(command, **_kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = transfer_approved_bundle(
        bundle_dir,
        tailscale_host="100.101.22.5",
        username="pi",
        verify_key=key.public_key(),
    )

    assert result.bundle_id == bundle_dir.name
    assert result.bytes_transferred > 0
    assert len(commands) == 2
    assert all(command[0] == "scp" for command in commands)
    assert all("BatchMode=yes" in " ".join(command) for command in commands)
    assert all("StrictHostKeyChecking=yes" in " ".join(command) for command in commands)
    assert commands[0][-1] == (
        "pi@100.101.22.5:/var/lib/self-healing-satellite/staging/"
        f"{result.bundle_id}.tar.gz"
    )
    assert commands[1][-1].endswith(f"{result.bundle_id}.manifest.json")
    assert not any(command[0] == "ssh" for command in commands)


def test_non_tailnet_host_and_tampered_package_are_rejected_before_scp(
    tmp_path, monkeypatch
):
    bundle_dir, key = approved_bundle(tmp_path)
    commands = []
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda command, **_kwargs: (
            commands.append(command)
            or subprocess.CompletedProcess(command, 0, "", "")
        ),
    )

    with pytest.raises(BundleTransferError) as error:
        transfer_approved_bundle(
            bundle_dir,
            tailscale_host="192.168.1.20",
            username="pi",
            verify_key=key.public_key(),
        )
    assert error.value.reason == "TAILSCALE_IP_REQUIRED"
    assert commands == []

    archive = bundle_dir / "bundle.tar.gz"
    archive.write_bytes(archive.read_bytes() + b"tamper")
    with pytest.raises(BundleTransferError) as error:
        transfer_approved_bundle(
            bundle_dir,
            tailscale_host="pi.tailnet.ts.net",
            username="pi",
            verify_key=key.public_key(),
        )
    assert error.value.reason == "APPROVED_BUNDLE_SIZE_MISMATCH"
    assert commands == []

class LifecycleStoreStub:
    def __init__(self):
        self.records = []

    def record_bundle_approval(self, **kwargs):
        self.records.append(kwargs)


def test_lifecycle_audit_records_the_decision_without_changing_the_audit_chain():
    audit = AuditStub()
    store = LifecycleStoreStub()
    wrapper = GroundLifecycleAudit(audit, store)

    entry = wrapper.append(
        "RECOVERY_BUNDLE_APPROVED",
        {
            "bundle_id": "bundle-approval-1",
            "incident_id": "incident-approval-1",
            "scenario_id": "scenario-approval-1",
            "sensor_id": "ina219",
            "physical_fault_id": "power_down",
            "base_fsm_version": "fsm-base",
            "fsm_version": "fsm-target",
            "recovery_sha256": "a" * 64,
            "package_sha256": "b" * 64,
            "approved_by": "operator-test",
            "approved_at": "2026-12-02T10:00:00Z",
        },
    )

    assert entry == {"entry_uid": "audit-1"}
    assert audit.entries[0][0] == "RECOVERY_BUNDLE_APPROVED"
    assert store.records[0]["approval_status"] == "APPROVED_SIGNED"
    assert store.records[0]["bundle_id"] == "bundle-approval-1"

    wrapper.append(
        "RECOVERY_BUNDLE_REJECTED",
        {
            "bundle_id": "bundle-approval-2",
            "incident_id": "incident-approval-1",
            "approved_by": "operator-test",
        },
    )
    assert store.records[1]["approval_status"] == "REJECTED"

    wrapper.append("SOME_OTHER_EVENT", {"bundle_id": "ignored"})
    assert len(store.records) == 2
