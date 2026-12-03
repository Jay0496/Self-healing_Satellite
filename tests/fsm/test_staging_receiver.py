import hashlib
import io
import json
import tarfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from flight.fsm.bundle_installer import BundleInstaller
from flight.fsm.policy import FSMPolicy, RecoveryRule
from flight.fsm.staging_receiver import StagingReceiver
from shared.protocol import RecoveryBundleManifest
from shared.security.signing import sign_document


def recovery_rule(*, bundle_id="bundle-1", sensor_id="ina219", fault_id="power_down"):
    return RecoveryRule(
        sensor_id=sensor_id,
        physical_fault_id=fault_id,
        bundle_id=bundle_id,
        recovery_entrypoint=f"recovery/{sensor_id}/recover.py",
        max_attempts=3,
        verify_samples=3,
        execution_timeout_seconds=2.0,
        verification_timeout_seconds=5.0,
    )


def make_bundle(
    directory: Path,
    *,
    bundle_id="bundle-1",
    incident_id="incident-1",
    scenario_id="scenario-1",
    private_key=None,
    base_policy=None,
):
    private_key = private_key or Ed25519PrivateKey.generate()
    base_policy = base_policy or FSMPolicy(version="fsm-1")
    rule = recovery_rule(bundle_id=bundle_id)
    candidate = base_policy.with_rule(rule, version="fsm-2")
    source = (
        b"def recover(context, sensor_adapter):\n"
        b"    return {\"status\": \"COMPLETED\"}\n"
    )
    policy_bytes = candidate.to_json().encode("utf-8")
    report_bytes = json.dumps(
        {
            "status": "PASS",
            "sandbox_profile": rule.sensor_id,
            "image_digest": f"sha256:{'a' * 64}",
            "recovery_sha256": hashlib.sha256(source).hexdigest(),
            "fsm_rules_sha256": hashlib.sha256(policy_bytes).hexdigest(),
            "passed": 12,
            "failed": 0,
            "skipped": 0,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    archive = directory / f"{bundle_id}.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        for name, content in {
            "fsm_rules.json": policy_bytes,
            "test_report.json": report_bytes,
            rule.recovery_entrypoint: source,
        }.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    package_bytes = archive.read_bytes()
    manifest = RecoveryBundleManifest(
        bundle_id=bundle_id,
        incident_id=incident_id,
        scenario_id=scenario_id,
        sensor_id=rule.sensor_id,
        physical_fault_id=rule.physical_fault_id,
        base_fsm_version=base_policy.version,
        fsm_version="fsm-2",
        recovery_version="recovery-1",
        package_sha256=hashlib.sha256(package_bytes).hexdigest(),
        package_size=len(package_bytes),
        test_report_sha256=hashlib.sha256(report_bytes).hexdigest(),
        sandbox_profile=rule.sensor_id,
        recovery_entrypoint=rule.recovery_entrypoint,
        created_at="2026-12-02T10:00:00Z",
        approved_by="operator-1",
        approved_at="2026-12-02T10:01:00Z",
    )
    signed = sign_document(manifest.to_dict(), private_key)
    manifest_path = directory / f"{bundle_id}.manifest.json"
    manifest_path.write_text(json.dumps(signed), encoding="utf-8")
    return archive, manifest_path, private_key, base_policy


def test_complete_staged_pair_is_verified_activated_and_cleaned_up(tmp_path):
    staging = tmp_path / "staging"
    staging.mkdir()
    archive, manifest_path, private_key, base = make_bundle(staging)
    installer = BundleInstaller(tmp_path / "bundles", private_key.public_key())
    activated = []
    receiver = StagingReceiver(
        installer,
        staging,
        current_policy=base,
        on_activated=lambda verified: activated.append(verified),
    )

    results = receiver.scan_once(expected_incident_id="incident-1")

    assert [result.status for result in results] == ["INSTALLED"]
    assert activated[0].manifest.bundle_id == "bundle-1"
    assert not archive.exists()
    assert not manifest_path.exists()
    assert json.loads((tmp_path / "bundles" / "active_bundle.json").read_text())[
        "bundle_id"
    ] == "bundle-1"


def test_partial_transfer_waits_for_the_archive(tmp_path):
    staging = tmp_path / "staging"
    staging.mkdir()
    _archive, manifest_path, private_key, base = make_bundle(staging)
    (staging / "bundle-1.tar.gz").unlink()
    receiver = StagingReceiver(
        BundleInstaller(tmp_path / "bundles", private_key.public_key()),
        staging,
        current_policy=base,
    )

    results = receiver.scan_once()

    assert [(result.bundle_id, result.status) for result in results] == [
        ("bundle-1", "INCOMPLETE")
    ]
    assert manifest_path.exists()


def test_invalid_signature_is_quarantined_without_activation(tmp_path):
    staging = tmp_path / "staging"
    staging.mkdir()
    archive, manifest_path, private_key, base = make_bundle(staging)
    document = json.loads(manifest_path.read_text())
    document["signature"] = "AAAA"
    manifest_path.write_text(json.dumps(document))
    activated = []
    receiver = StagingReceiver(
        BundleInstaller(tmp_path / "bundles", private_key.public_key()),
        staging,
        current_policy=base,
        on_activated=activated.append,
    )

    results = receiver.scan_once()

    assert results[0].status == "REJECTED"
    assert results[0].reason == "MANIFEST_SIGNATURE_INVALID"
    assert activated == []
    assert not archive.exists() and not manifest_path.exists()
    assert (staging / "rejected" / "bundle-1" / "error.json").is_file()


def test_staged_name_must_match_the_signed_bundle_id(tmp_path):
    staging = tmp_path / "staging"
    staging.mkdir()
    archive, manifest_path, private_key, base = make_bundle(staging)
    archive.rename(staging / "different.tar.gz")
    manifest_path.rename(staging / "different.manifest.json")
    receiver = StagingReceiver(
        BundleInstaller(tmp_path / "bundles", private_key.public_key()),
        staging,
        current_policy=base,
    )

    results = receiver.scan_once()

    assert results[0].status == "REJECTED"
    assert results[0].reason == "BUNDLE_ID_MISMATCH"
    assert not (tmp_path / "bundles" / "active_bundle.json").exists()


def test_activation_callback_failure_is_reported_but_files_are_cleaned(tmp_path):
    staging = tmp_path / "staging"
    staging.mkdir()
    archive, manifest_path, private_key, base = make_bundle(staging)

    def fail(_verified):
        raise RuntimeError("engine busy")

    receiver = StagingReceiver(
        BundleInstaller(tmp_path / "bundles", private_key.public_key()),
        staging,
        current_policy=base,
        on_activated=fail,
    )

    results = receiver.scan_once()

    assert results[0].status == "INSTALLED_CALLBACK_FAILED"
    assert results[0].reason == "CALLBACK_ERROR:RuntimeError"
    assert not archive.exists() and not manifest_path.exists()
