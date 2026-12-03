import io
import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from flight.fsm.policy import FSMPolicy, RecoveryRule
from flight.fault_injection.injector import FAULTS
from ground.sandbox.runner import DockerSandboxRunner, SandboxRunError


def build_candidate(root: Path, *, sensor_id="ina219", fault_id="power_down"):
    rule = RecoveryRule(
        sensor_id=sensor_id,
        physical_fault_id=fault_id,
        bundle_id="bundle-1",
        recovery_entrypoint=f"recovery/{sensor_id}/recover.py",
        max_attempts=3,
        verify_samples=3,
        execution_timeout_seconds=2.0,
        verification_timeout_seconds=5.0,
    )
    base = FSMPolicy(version="fsm-1")
    candidate = base.with_rule(rule, version="fsm-2")
    source = (
        "def recover(context, sensor_adapter):\n"
        "    sensor_id = context['sensor_id']\n"
        "    snapshot = context['pre_fault_snapshot']\n"
        "    sensor_adapter.write_register(\n"
        "        sensor_id, snapshot['register'], snapshot['original_value']\n"
        "    )\n"
        "    return {'status': 'COMPLETED'}\n"
    ).encode()
    recovery_path = root / "recovery" / sensor_id / "recover.py"
    recovery_path.parent.mkdir(parents=True, exist_ok=True)
    recovery_path.write_bytes(source)
    rules = candidate.to_json().encode()
    (root / "fsm_rules.json").write_bytes(rules)
    return base, source, rules


def passing_report(source: bytes, rules: bytes, sensor_id="ina219"):
    return {
        "status": "PASS",
        "sandbox_profile": sensor_id,
        "recovery_sha256": hashlib.sha256(source).hexdigest(),
        "fsm_rules_sha256": hashlib.sha256(rules).hexdigest(),
        "passed": 4,
        "failed": 0,
        "skipped": 0,
    }


def test_all_12_mock_fixtures_match_the_real_injector_transformations():
    fixture_root = Path(__file__).resolve().parents[1] / "sensors"
    count = 0
    for sensor_id, faults in FAULTS.items():
        for fault_id, (register, transform) in faults.items():
            fixture = json.loads(
                (fixture_root / sensor_id / "fixtures" / f"{fault_id}.json").read_text()
            )
            assert fixture["sensor_id"] == sensor_id
            assert fixture["physical_fault_id"] == fault_id
            assert fixture["register"] == register
            assert fixture["faulted_value"] == transform(fixture["original_value"])
            count += 1
    assert count == 12


def test_docker_build_context_is_allowlisted_and_excludes_secrets():
    repo = Path(__file__).resolve().parents[3]
    lines = (repo / ".dockerignore").read_text().splitlines()

    assert lines[0] == "**"
    assert "!ground/sandbox/container_runner.py" in lines
    assert "!ground/sandbox/sensors/**" in lines
    assert "!flight/fsm/no_op_stub.py" in lines
    assert not any(line.startswith("!.env") for line in lines)
    assert not any(line.startswith("!.g29_secrets") for line in lines)


def test_candidate_runs_with_isolated_fixed_docker_options_and_report(tmp_path, monkeypatch):
    source_dir = tmp_path / "candidate-source"
    source_dir.mkdir()
    base, source, rules = build_candidate(source_dir)
    (source_dir / ".env").write_text("MUST_NOT_BE_COPIED")
    calls = []
    image_digest = f"sha256:{'a' * 64}"

    def fake_run(command, **kwargs):
        calls.append(command)
        if command[1:3] == ["image", "inspect"]:
            return subprocess.CompletedProcess(command, 0, image_digest, "")
        if command[1] == "create":
            mount = command[command.index("--mount") + 1]
            source_mount = mount.split("source=", 1)[1].split(",target=", 1)[0]
            staged = Path(source_mount)
            assert set(p.name for p in staged.iterdir()) == {"recovery", "fsm_rules.json"}
            assert not (staged / ".env").exists()
            return subprocess.CompletedProcess(command, 0, "b" * 64, "")
        if command[1:3] == ["rm", "-f"]:
            return subprocess.CompletedProcess(command, 0, "", "")
        raise AssertionError(f"unexpected docker command: {command}")

    class AttachedProcess:
        def __init__(self, command, **_kwargs):
            calls.append(command)
            self.stdout = io.BytesIO(
                b"SANDBOX_REPORT="
                + json.dumps(passing_report(source, rules)).encode()
                + b"\n"
            )

        def wait(self, timeout=None):
            return 0

        def kill(self):
            return None

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(subprocess, "Popen", AttachedProcess)
    runner = DockerSandboxRunner(work_root=tmp_path / "sandbox-work")

    report = runner.run_candidate(
        source_dir,
        sensor_id="ina219",
        physical_fault_id="power_down",
        base_policy=base,
    )

    assert report["status"] == "PASS"
    assert report["image_digest"] == image_digest
    create = calls[1]
    assert image_digest in create
    for required in (
        "--network=none",
        "--ipc=none",
        "--read-only",
        "--user=65532:65532",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--pids-limit=64",
        "--memory=256m",
        "--cpus=1",
    ):
        assert required in create
    assert not any(arg.startswith("--device") for arg in create)
    assert not any("docker.sock" in arg for arg in create)
    mount = create[create.index("--mount") + 1]
    assert str(source_dir) not in mount
    assert create.count("--mount") == 1
    assert calls[-1][1:3] == ["rm", "-f"]


def test_candidate_with_wrong_fault_or_policy_is_rejected_before_docker(tmp_path, monkeypatch):
    source_dir = tmp_path / "candidate"
    source_dir.mkdir()
    base, _source, _rules = build_candidate(source_dir)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("Docker called")),
    )
    runner = DockerSandboxRunner(work_root=tmp_path / "sandbox-work")

    with pytest.raises(SandboxRunError) as error:
        runner.run_candidate(
            source_dir,
            sensor_id="ina219",
            physical_fault_id="adc_disabled",
            base_policy=base,
        )
    assert error.value.reason == "TARGET_RULE_MISMATCH"


def test_candidate_timeout_removes_container(tmp_path, monkeypatch):
    source_dir = tmp_path / "candidate"
    source_dir.mkdir()
    base, _source, _rules = build_candidate(source_dir)
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        if command[1:3] == ["image", "inspect"]:
            return subprocess.CompletedProcess(command, 0, f"sha256:{'a' * 64}", "")
        if command[1] == "create":
            return subprocess.CompletedProcess(command, 0, "b" * 64, "")
        if command[1:3] == ["rm", "-f"]:
            return subprocess.CompletedProcess(command, 0, "", "")
        raise AssertionError(command)

    class TimedOutProcess:
        def __init__(self, command, **_kwargs):
            calls.append(command)
            self.stdout = io.BytesIO()
            self.wait_calls = 0

        def wait(self, timeout=None):
            self.wait_calls += 1
            if self.wait_calls == 1:
                raise subprocess.TimeoutExpired("docker start --attach", timeout=timeout)
            return -9

        def kill(self):
            return None

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(subprocess, "Popen", TimedOutProcess)
    runner = DockerSandboxRunner(work_root=tmp_path / "sandbox-work")

    with pytest.raises(SandboxRunError) as error:
        runner.run_candidate(
            source_dir,
            sensor_id="ina219",
            physical_fault_id="power_down",
            base_policy=base,
            timeout_seconds=1,
        )
    assert error.value.reason == "SANDBOX_TIMEOUT"
    assert calls[-1][1:3] == ["rm", "-f"]


def test_sandbox_report_hash_mismatch_is_rejected():
    with pytest.raises(SandboxRunError) as error:
        DockerSandboxRunner._validate_report(
            {
                **passing_report(b"source", b"rules"),
                "recovery_sha256": "0" * 64,
            },
            sensor_id="ina219",
            image_digest=f"sha256:{'a' * 64}",
            recovery_digest=hashlib.sha256(b"source").hexdigest(),
            rules_digest=hashlib.sha256(b"rules").hexdigest(),
        )
    assert error.value.reason == "SANDBOX_REPORT_MISMATCH"
