import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from flight.fsm.bundle_installer import BundleInstallError, BundleInstaller
from flight.fsm.policy import FSMPolicy, RecoveryRule
from shared.protocol import RecoveryBundleManifest
from shared.security.signing import sign_document


def recovery_rule(
    *,
    sensor_id="ina219",
    physical_fault_id="power_down",
    bundle_id="bundle-1",
):
    return RecoveryRule(
        sensor_id=sensor_id,
        physical_fault_id=physical_fault_id,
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
    private_key=None,
    base_policy=None,
    rule=None,
    bundle_id="bundle-1",
    incident_id="incident-1",
    scenario_id="scenario-1",
    fsm_version="fsm-2",
    recovery_source=(
        b"def recover(context, sensor_adapter):\n"
        b"    return {\"status\": \"COMPLETED\"}\n"
    ),
    report_status="PASS",
    report_overrides=None,
    extra_members=None,
    archive_path=None,
):
    private_key = private_key or Ed25519PrivateKey.generate()
    base_policy = base_policy or FSMPolicy(version="fsm-1")
    rule = rule or recovery_rule(bundle_id=bundle_id)
    candidate = base_policy.with_rule(rule, version=fsm_version)
    policy_bytes = candidate.to_json().encode("utf-8")
    recovery_digest = hashlib.sha256(recovery_source).hexdigest()
    rules_digest = hashlib.sha256(policy_bytes).hexdigest()
    report = {
        "status": report_status,
        "sandbox_profile": rule.sensor_id,
        "image_digest": f"sha256:{'a' * 64}",
        "recovery_sha256": recovery_digest,
        "fsm_rules_sha256": rules_digest,
        "passed": 12,
        "failed": 0,
        "skipped": 0,
    }
    if report_overrides:
        report.update(report_overrides)
    report_bytes = json.dumps(report, sort_keys=True, separators=(",", ":")).encode()
    members = {
        "fsm_rules.json": policy_bytes,
        "test_report.json": report_bytes,
        rule.recovery_entrypoint: recovery_source,
    }
    if extra_members:
        members.update(extra_members)
    archive_path = archive_path or directory / f"{bundle_id}.tar.gz"
    with tarfile.open(archive_path, "w:gz") as archive:
        for name, content in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))

    package_bytes = archive_path.read_bytes()
    manifest = RecoveryBundleManifest(
        bundle_id=bundle_id,
        incident_id=incident_id,
        scenario_id=scenario_id,
        sensor_id=rule.sensor_id,
        physical_fault_id=rule.physical_fault_id,
        base_fsm_version=base_policy.version,
        fsm_version=fsm_version,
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
    signed_manifest = sign_document(manifest.to_dict(), private_key)
    return archive_path, signed_manifest, private_key, base_policy, candidate


def install_bundle(tmp_path, **kwargs):
    archive, manifest, private_key, current_policy, candidate = make_bundle(
        tmp_path, **kwargs
    )
    installer = BundleInstaller(tmp_path / "edge-bundles", private_key.public_key())
    verified = installer.install(
        archive,
        manifest,
        current_policy,
        expected_incident_id="incident-1",
    )
    return installer, verified, archive, manifest, current_policy, candidate


def test_valid_bundle_is_verified_promoted_and_atomically_activated(tmp_path):
    installer, verified, _archive, _manifest, base_policy, candidate = install_bundle(
        tmp_path
    )
    root = tmp_path / "edge-bundles"

    assert verified.policy == candidate
    assert verified.rule == recovery_rule()
    assert verified.directory == root / "approved" / "bundle-1"
    assert (verified.directory / "manifest.json").is_file()
    assert (verified.directory / "fsm_rules.json").read_bytes() == candidate.to_json().encode()
    assert "def recover(context, sensor_adapter)" in (
        verified.directory / "recovery/ina219/recover.py"
    ).read_text()
    assert json.loads((root / "active_bundle.json").read_text()) == verified.active_pointer
    assert list((root / "staging").iterdir()) == []
    assert base_policy.version == "fsm-1"


def test_load_approved_bundle_reverifies_a_retained_bundle_without_executing_it(
    tmp_path,
):
    installer, verified, *_ = install_bundle(tmp_path)
    active_before = (tmp_path / "edge-bundles" / "active_bundle.json").read_bytes()

    loaded = installer.load_approved_bundle("bundle-1")

    assert loaded.rule == verified.rule
    assert loaded.directory == verified.directory
    assert loaded.policy == verified.policy
    assert (tmp_path / "edge-bundles" / "active_bundle.json").read_bytes() == active_before
    (loaded.directory / "recovery/ina219/recover.py").write_text(
        "def recover(context, sensor_adapter):\n    return {'status': 'COMPLETED'}\n"
    )
    with pytest.raises(BundleInstallError) as error:
        installer.load_approved_bundle("bundle-1")
    assert error.value.reason == "APPROVED_BUNDLE_TAMPERED"


def test_installer_never_executes_recovery_function(tmp_path):
    marker = tmp_path / "executed.txt"
    source = (
        "def recover(context, sensor_adapter):\n"
        "    return 1 / 0\n"
    ).encode()
    _, verified, *_ = install_bundle(tmp_path, recovery_source=source)

    assert not marker.exists()
    assert (verified.directory / "recovery/ina219/recover.py").read_bytes() == source


def test_unsigned_foreign_or_tampered_manifest_is_rejected(tmp_path):
    archive, signed, private, policy, _candidate = make_bundle(tmp_path)
    installer = BundleInstaller(tmp_path / "edge", private.public_key())

    unsigned = {key: value for key, value in signed.items() if key != "signature"}
    with pytest.raises(BundleInstallError):
        installer.install(archive, unsigned, policy)

    foreign_key = Ed25519PrivateKey.generate()
    foreign = sign_document(
        {key: value for key, value in signed.items() if key != "signature"},
        foreign_key,
    )
    with pytest.raises(BundleInstallError):
        installer.install(archive, foreign, policy)

    tampered_manifest = {**signed, "approved_by": "other-operator"}
    with pytest.raises(BundleInstallError):
        installer.install(archive, tampered_manifest, policy)
    assert not (tmp_path / "edge" / "active_bundle.json").exists()


def test_modified_archive_and_wrong_incident_are_rejected(tmp_path):
    archive, signed, private, policy, _candidate = make_bundle(tmp_path)
    installer = BundleInstaller(tmp_path / "edge", private.public_key())

    archive.write_bytes(archive.read_bytes() + b"tamper")
    with pytest.raises(BundleInstallError, match="signed manifest"):
        installer.install(archive, signed, policy)

    archive, signed, private, policy, _candidate = make_bundle(
        tmp_path, bundle_id="bundle-2"
    )
    installer = BundleInstaller(tmp_path / "edge-2", private.public_key())
    with pytest.raises(BundleInstallError) as error:
        installer.install(archive, signed, policy, expected_incident_id="other-incident")
    assert error.value.reason == "INCIDENT_MISMATCH"


def test_wrong_base_or_sensor_fault_rule_is_rejected(tmp_path):
    archive, signed, private, _policy, _candidate = make_bundle(tmp_path)
    installer = BundleInstaller(tmp_path / "edge", private.public_key())
    with pytest.raises(BundleInstallError) as error:
        installer.install(archive, signed, FSMPolicy(version="fsm-stale"))
    assert error.value.reason == "BASE_VERSION_MISMATCH"

    wrong_rule = recovery_rule(
        sensor_id="mpu6050",
        physical_fault_id="sleep",
        bundle_id="bundle-3",
    )
    archive, signed, private, policy, _candidate = make_bundle(
        tmp_path,
        bundle_id="bundle-3",
        rule=wrong_rule,
    )
    unsigned_body = {key: value for key, value in signed.items() if key != "signature"}
    unsigned_body["physical_fault_id"] = "power_down"
    signed = sign_document(unsigned_body, private)
    installer = BundleInstaller(tmp_path / "edge-3", private.public_key())
    with pytest.raises(BundleInstallError) as error:
        installer.install(archive, signed, policy, expected_incident_id="incident-1")
    assert error.value.reason == "TARGET_RULE_MISMATCH"


@pytest.mark.parametrize(
    "extra_members",
    [
        {"../../outside.txt": b"escape"},
        {"recovery/ina219/no_op_stub.py": b"replace no-op"},
        {"unexpected.txt": b"unexpected"},
    ],
)
def test_path_traversal_extra_file_and_duplicate_member_are_rejected(
    tmp_path, extra_members
):
    archive, signed, private, policy, _candidate = make_bundle(
        tmp_path,
        bundle_id="bundle-malicious",
        extra_members=extra_members,
    )
    installer = BundleInstaller(tmp_path / "edge", private.public_key())

    with pytest.raises(BundleInstallError):
        installer.install(archive, signed, policy)
    assert not (tmp_path / "outside.txt").exists()
    assert not (tmp_path / "edge" / "active_bundle.json").exists()


def test_tar_symlink_member_is_rejected(tmp_path):
    archive, signed, private, policy, _candidate = make_bundle(tmp_path)
    with tarfile.open(archive, "r:gz") as original:
        original_files = {
            member.name: original.extractfile(member).read()
            for member in original.getmembers()
            if member.isfile()
        }
    source_name = "recovery/ina219/recover.py"
    original_files.pop(source_name)
    with tarfile.open(archive, "w:gz") as malicious:
        for name, content in original_files.items():
            item = tarfile.TarInfo(name)
            item.size = len(content)
            malicious.addfile(item, io.BytesIO(content))
        link = tarfile.TarInfo(source_name)
        link.type = tarfile.SYMTYPE
        link.linkname = "../../outside.py"
        malicious.addfile(link)
    body = {key: value for key, value in signed.items() if key != "signature"}
    body["package_sha256"] = hashlib.sha256(archive.read_bytes()).hexdigest()
    body["package_size"] = archive.stat().st_size
    signed = sign_document(body, private)
    installer = BundleInstaller(tmp_path / "edge", private.public_key())

    with pytest.raises(BundleInstallError):
        installer.install(archive, signed, policy)
    assert not (tmp_path / "outside.py").exists()


def test_sandbox_report_must_pass_and_bind_exact_source_and_rules(tmp_path):
    for suffix, overrides, status in (
        ("bad-status", {}, "FAIL"),
        ("bad-source", {"recovery_sha256": "0" * 64}, "PASS"),
        ("bad-rules", {"fsm_rules_sha256": "0" * 64}, "PASS"),
    ):
        archive, signed, private, policy, _candidate = make_bundle(
            tmp_path,
            bundle_id=f"bundle-{suffix}",
            report_status=status,
            report_overrides=overrides,
        )
        installer = BundleInstaller(tmp_path / f"edge-{suffix}", private.public_key())
        with pytest.raises(BundleInstallError) as error:
            installer.install(archive, signed, policy)
        assert error.value.reason == "SANDBOX_REPORT_REJECTED"


@pytest.mark.parametrize(
    "source",
    [
        b"not python !!!",
        b"def recover(context):\n    return None\n",
        b"async def recover(context, sensor_adapter):\n    return None\n",
        b"print('top-level side effect')\ndef recover(context, sensor_adapter):\n    return None\n",
        b"def recover(context, sensor_adapter):\n    open('/tmp/file', 'w')\n    return {'status':'COMPLETED'}\n",
        b"def recover(context, sensor_adapter):\n    import os\n    return {'status':'COMPLETED'}\n",
    ],
)
def test_fixed_recovery_entrypoint_signature_is_required(tmp_path, source):
    archive, signed, private, policy, _candidate = make_bundle(
        tmp_path,
        bundle_id="bundle-invalid-entrypoint",
        recovery_source=source,
    )
    installer = BundleInstaller(tmp_path / "edge", private.public_key())

    with pytest.raises(BundleInstallError) as error:
        installer.install(archive, signed, policy)
    assert error.value.reason == "RECOVERY_ENTRYPOINT_INVALID"


def test_bundle_cannot_change_other_rules_or_global_retry_limit(tmp_path):
    base = FSMPolicy(version="fsm-1", max_ground_generations=2)
    candidate = base.with_rule(recovery_rule(), version="fsm-2")
    unsafe = FSMPolicy(
        version=candidate.version,
        rules=candidate.rules,
        max_ground_generations=0,
    )
    archive, signed, private, _policy, _ = make_bundle(tmp_path)
    # Replace the archive's policy with one that changes the trusted retry cap,
    # and sign the new bytes to simulate an approved but out-of-policy bundle.
    recovery_source = (
        b"def recover(context, sensor_adapter):\n"
        b"    return {\"status\": \"COMPLETED\"}\n"
    )
    recovery_digest = hashlib.sha256(recovery_source).hexdigest()
    rules_bytes = unsafe.to_json().encode()
    rules_digest = hashlib.sha256(rules_bytes).hexdigest()
    report_bytes = json.dumps({
        "status": "PASS",
        "sandbox_profile": "ina219",
        "image_digest": f"sha256:{'a' * 64}",
        "recovery_sha256": recovery_digest,
        "fsm_rules_sha256": rules_digest,
        "passed": 12,
        "failed": 0,
        "skipped": 0,
    }, sort_keys=True, separators=(",", ":")).encode()
    with tarfile.open(archive, "w:gz") as bundle:
        for name, content in {
            "fsm_rules.json": rules_bytes,
            "test_report.json": report_bytes,
            "recovery/ina219/recover.py": recovery_source,
        }.items():
            item = tarfile.TarInfo(name)
            item.size = len(content)
            bundle.addfile(item, io.BytesIO(content))
    signed_body = RecoveryBundleManifest(
        bundle_id="bundle-1",
        incident_id="incident-1",
        scenario_id="scenario-1",
        sensor_id="ina219",
        physical_fault_id="power_down",
        base_fsm_version="fsm-1",
        fsm_version="fsm-2",
        recovery_version="recovery-1",
        package_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
        package_size=archive.stat().st_size,
        test_report_sha256=hashlib.sha256(report_bytes).hexdigest(),
        sandbox_profile="ina219",
        recovery_entrypoint="recovery/ina219/recover.py",
        created_at="2026-12-02T10:00:00Z",
        approved_by="operator-1",
        approved_at="2026-12-02T10:01:00Z",
    )
    signed = sign_document(signed_body.to_dict(), private)
    installer = BundleInstaller(tmp_path / "edge", private.public_key())

    with pytest.raises(BundleInstallError) as error:
        installer.install(archive, signed, base)
    assert error.value.reason == "UNAUTHORIZED_POLICY_CHANGE"


def test_second_install_preserves_previous_bundle_and_rollback_restores_it(tmp_path):
    private = Ed25519PrivateKey.generate()
    root = tmp_path / "edge"
    installer = BundleInstaller(root, private.public_key())
    archive1, signed1, _, policy1, candidate1 = make_bundle(
        tmp_path,
        private_key=private,
        bundle_id="bundle-1",
        fsm_version="fsm-2",
    )
    first = installer.install(archive1, signed1, policy1)

    rule2 = recovery_rule(
        physical_fault_id="adc_disabled",
        bundle_id="bundle-2",
    )
    archive2, signed2, _, _base, candidate2 = make_bundle(
        tmp_path,
        private_key=private,
        base_policy=first.policy,
        rule=rule2,
        bundle_id="bundle-2",
        incident_id="incident-2",
        scenario_id="scenario-2",
        fsm_version="fsm-3",
    )
    second = installer.install(archive2, signed2, first.policy)

    assert candidate1.version == "fsm-2"
    assert candidate2.version == "fsm-3"
    assert json.loads((root / "active_bundle.json").read_text())["bundle_id"] == "bundle-2"
    assert (root / "approved" / "bundle-1").is_dir()
    assert (root / "approved" / "bundle-2").is_dir()

    rolled_back = installer.rollback()
    assert rolled_back["bundle_id"] == "bundle-1"
    assert json.loads((root / "active_bundle.json").read_text())["bundle_id"] == "bundle-1"
    assert second.directory.is_dir()


def test_duplicate_transfer_is_idempotent_and_detects_installed_tampering(tmp_path):
    installer, verified, archive, manifest, base_policy, _candidate = install_bundle(tmp_path)
    repeated = installer.install(
        archive,
        manifest,
        verified.policy,
        expected_incident_id="incident-1",
    )
    assert repeated.active_pointer == verified.active_pointer

    installed_source = verified.directory / "recovery/ina219/recover.py"
    installed_source.write_text("# local tamper\n")
    with pytest.raises(BundleInstallError) as error:
        installer.install(
            archive,
            manifest,
            verified.policy,
            expected_incident_id="incident-1",
        )
    assert error.value.reason == "APPROVED_BUNDLE_TAMPERED"
    assert base_policy.version == "fsm-1"


def test_rollback_without_prior_activation_is_rejected(tmp_path):
    installer = BundleInstaller(tmp_path / "edge", Ed25519PrivateKey.generate().public_key())
    with pytest.raises(BundleInstallError) as error:
        installer.rollback()
    assert error.value.reason == "NO_ROLLBACK_TARGET"
