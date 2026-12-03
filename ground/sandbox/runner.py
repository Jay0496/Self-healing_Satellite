"""Host-side disposable Docker runner for untrusted recovery candidates."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
import threading
from pathlib import Path, PurePosixPath
from typing import Any

from flight.fsm.policy import FSMPolicy
from shared.protocol import SUPPORTED_PHYSICAL_FAULTS
from shared.security.recovery_source import RecoverySourceError, validate_recovery_source

MAX_SOURCE_BYTES = 256_000
MAX_RULES_BYTES = 1_000_000
MAX_REPORT_BYTES = 64_000
MAX_CONTAINER_OUTPUT_BYTES = 64_000
MAX_RUN_SECONDS = 300
_IMAGE_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{12,64}$")


class SandboxRunError(RuntimeError):
    """The candidate could not be safely staged or sandboxed."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


class DockerSandboxRunner:
    """Run one sensor-specific candidate with no network or host secrets."""

    def __init__(
        self,
        *,
        work_root: str | Path | None = None,
        docker_executable: str = "docker",
    ) -> None:
        self.work_root = Path(
            work_root or (Path(tempfile.gettempdir()) / "g29-sandbox-work")
        ).expanduser().resolve()
        self.docker_executable = docker_executable
        self._lock = threading.Lock()

    def run_candidate(
        self,
        candidate_dir: str | Path,
        *,
        sensor_id: str,
        physical_fault_id: str,
        base_policy: FSMPolicy,
        timeout_seconds: int = MAX_RUN_SECONDS,
    ) -> dict[str, Any]:
        """Return a bounded report; candidate code executes only in Docker."""
        self._validate_target(sensor_id, physical_fault_id, timeout_seconds)
        base_policy.validate()
        source, rules_bytes, candidate_policy = self._read_candidate(
            candidate_dir,
            sensor_id,
            physical_fault_id,
            base_policy,
        )
        recovery_digest = hashlib.sha256(source).hexdigest()
        rules_digest = hashlib.sha256(rules_bytes).hexdigest()
        if candidate_policy.version == base_policy.version:
            raise SandboxRunError(
                "NON_ADVANCING_FSM_VERSION", "candidate FSM version must advance its base"
            )
        image = f"g29-sandbox-{sensor_id}:py312-v1"

        with self._lock, tempfile.TemporaryDirectory(
            prefix=f"candidate-{sensor_id}-",
            dir=self._ensure_work_root(),
        ) as temporary:
            candidate_mount = Path(temporary) / "candidate"
            self._write_candidate(candidate_mount, sensor_id, source, rules_bytes)
            image_digest = self._inspect_image(image)
            report = self._run_container(
                image_digest=image_digest,
                candidate_mount=candidate_mount,
                sensor_id=sensor_id,
                physical_fault_id=physical_fault_id,
                timeout_seconds=timeout_seconds,
                recovery_digest=recovery_digest,
                rules_digest=rules_digest,
            )
        return report

    @staticmethod
    def _validate_target(sensor_id: str, fault_id: str, timeout_seconds: int) -> None:
        if sensor_id not in SUPPORTED_PHYSICAL_FAULTS:
            raise SandboxRunError("UNSUPPORTED_SENSOR", "no sandbox profile for sensor")
        if fault_id not in SUPPORTED_PHYSICAL_FAULTS[sensor_id]:
            raise SandboxRunError("UNSUPPORTED_FAULT", "fault is not in the sensor profile")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, int)
            or not 1 <= timeout_seconds <= MAX_RUN_SECONDS
        ):
            raise SandboxRunError(
                "INVALID_TIMEOUT", f"timeout_seconds must be in [1, {MAX_RUN_SECONDS}]"
            )

    @staticmethod
    def _read_candidate(
        candidate_dir: str | Path,
        sensor_id: str,
        fault_id: str,
        base_policy: FSMPolicy,
    ) -> tuple[bytes, bytes, FSMPolicy]:
        root = Path(candidate_dir).expanduser()
        if root.is_symlink() or not root.is_dir():
            raise SandboxRunError("INVALID_CANDIDATE_DIR", "candidate must be a regular directory")
        recovery_rel = PurePosixPath("recovery") / sensor_id / "recover.py"
        source = DockerSandboxRunner._read_fixed_file(
            root, recovery_rel, MAX_SOURCE_BYTES, "recovery source"
        )
        rules_bytes = DockerSandboxRunner._read_fixed_file(
            root, PurePosixPath("fsm_rules.json"), MAX_RULES_BYTES, "FSM rules"
        )
        if not source:
            raise SandboxRunError("SOURCE_SIZE_LIMIT", "candidate recovery source is empty")
        if not rules_bytes:
            raise SandboxRunError("RULES_SIZE_LIMIT", "candidate FSM rules are empty")
        try:
            validate_recovery_source(source, maximum_bytes=MAX_SOURCE_BYTES)
        except RecoverySourceError as exc:
            raise SandboxRunError("INVALID_RECOVERY_SOURCE", str(exc)) from exc
        try:
            candidate_policy = FSMPolicy.from_json(rules_bytes)
        except (ValueError, TypeError) as exc:
            raise SandboxRunError("INVALID_FSM_POLICY", "candidate FSM policy is invalid") from exc
        rule = candidate_policy.find_rule(sensor_id, fault_id)
        if rule is None or rule.recovery_entrypoint != recovery_rel.as_posix():
            raise SandboxRunError("TARGET_RULE_MISMATCH", "FSM rules do not match sandbox target")
        try:
            expected_policy = base_policy.with_rule(rule, version=candidate_policy.version)
        except ValueError as exc:
            raise SandboxRunError("UNSAFE_FSM_POLICY", str(exc)) from exc
        if candidate_policy != expected_policy:
            raise SandboxRunError(
                "UNAUTHORIZED_POLICY_CHANGE",
                "sandbox candidate may only change its target recovery rule",
            )
        return source, rules_bytes, candidate_policy

    @staticmethod
    def _read_fixed_file(
        root: Path,
        relative: PurePosixPath,
        maximum_bytes: int,
        label: str,
    ) -> bytes:
        candidate_root = root.resolve()
        path = root
        try:
            for component in relative.parts:
                path = path / component
                if path.is_symlink():
                    raise SandboxRunError(
                        "CANDIDATE_SYMLINK", f"candidate {label} path cannot contain symlinks"
                    )
            resolved = path.resolve(strict=True)
            if candidate_root not in resolved.parents or not resolved.is_file():
                raise SandboxRunError(
                    "INVALID_CANDIDATE_PATH", f"candidate {label} is outside its root"
                )
            if resolved.stat().st_size > maximum_bytes:
                raise SandboxRunError(
                    "CANDIDATE_SIZE_LIMIT", f"candidate {label} exceeds its size limit"
                )
            return resolved.read_bytes()
        except SandboxRunError:
            raise
        except OSError as exc:
            raise SandboxRunError(
                "MISSING_CANDIDATE_FILE", f"candidate {label} is unavailable"
            ) from exc

    def _ensure_work_root(self) -> str:
        if self.work_root.is_symlink():
            raise SandboxRunError("UNSAFE_WORK_ROOT", "sandbox work root cannot be a symlink")
        self.work_root.mkdir(parents=True, exist_ok=True)
        if not self.work_root.is_dir() or "," in str(self.work_root):
            raise SandboxRunError(
                "UNSAFE_WORK_ROOT", "sandbox work root must be a directory without commas"
            )
        return str(self.work_root)

    @staticmethod
    def _write_candidate(
        mount: Path,
        sensor_id: str,
        source: bytes,
        rules_bytes: bytes,
    ) -> None:
        recovery = mount / "recovery" / sensor_id / "recover.py"
        recovery.parent.mkdir(parents=True, exist_ok=True)
        recovery.write_bytes(source)
        (mount / "fsm_rules.json").write_bytes(rules_bytes)

    def _docker(
        self,
        args: list[str],
        *,
        timeout: float,
    ) -> subprocess.CompletedProcess[str]:
        try:
            result = subprocess.run(
                [self.docker_executable, *args],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise SandboxRunError("DOCKER_CLI_TIMEOUT", "Docker command timed out") from exc
        except OSError as exc:
            raise SandboxRunError(
                "DOCKER_UNAVAILABLE", "Docker CLI is unavailable; sandbox run was not executed"
            ) from exc
        if result.returncode != 0:
            raise SandboxRunError(
                "DOCKER_COMMAND_FAILED",
                (result.stderr or "Docker command failed")[:500],
            )
        return result

    def _inspect_image(self, image: str) -> str:
        result = self._docker(
            ["image", "inspect", "--format={{.Id}}", image],
            timeout=10,
        )
        digest = result.stdout.strip()
        if not _IMAGE_DIGEST_RE.fullmatch(digest):
            raise SandboxRunError("INVALID_IMAGE_DIGEST", "sandbox image has no valid immutable ID")
        return digest

    def _run_container(
        self,
        *,
        image_digest: str,
        candidate_mount: Path,
        sensor_id: str,
        physical_fault_id: str,
        timeout_seconds: int,
        recovery_digest: str,
        rules_digest: str,
    ) -> dict[str, Any]:
        if os.name == "nt":
            mount_source = str(candidate_mount.resolve()).replace("\\", "/")
        else:
            mount_source = str(candidate_mount.resolve())
        if any(character in mount_source for character in ("\n", "\r", ",")):
            raise SandboxRunError("INVALID_MOUNT_PATH", "candidate mount path is not representable")

        create_args = [
            "create",
            "--network=none",
            "--ipc=none",
            "--read-only",
            "--user=65532:65532",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--log-driver=none",
            "--pids-limit=64",
            "--memory=256m",
            "--cpus=1",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=32m",
            "--mount",
            f"type=bind,source={mount_source},target=/candidate,readonly",
            image_digest,
            "--sensor-id", sensor_id,
            "--physical-fault-id", physical_fault_id,
        ]
        container_id = ""
        cleanup_error: str | None = None
        try:
            created = self._docker(create_args, timeout=20)
            container_id = created.stdout.strip()
            if not _CONTAINER_ID_RE.fullmatch(container_id):
                raise SandboxRunError("INVALID_CONTAINER_ID", "Docker returned an invalid container ID")
            output, exit_code = self._start_attached(container_id, timeout_seconds)
            report_lines = [
                line[len("SANDBOX_REPORT="):]
                for line in output.decode("utf-8", errors="replace").splitlines()
                if line.startswith("SANDBOX_REPORT=")
            ]
            if len(report_lines) != 1 or len(report_lines[0].encode("utf-8")) > MAX_REPORT_BYTES:
                raise SandboxRunError(
                    "INVALID_SANDBOX_REPORT", "sandbox must emit one bounded structured report"
                )
            try:
                report = json.loads(report_lines[0])
            except (ValueError, RecursionError) as exc:
                raise SandboxRunError(
                    "INVALID_SANDBOX_REPORT", "sandbox report is not valid JSON"
                ) from exc
            return self._validate_report(
                report,
                sensor_id=sensor_id,
                image_digest=image_digest,
                recovery_digest=recovery_digest,
                rules_digest=rules_digest,
                exit_code=exit_code,
            )
        except SandboxRunError as exc:
            if exc.reason == "DOCKER_CLI_TIMEOUT":
                raise SandboxRunError("SANDBOX_TIMEOUT", "candidate exceeded sandbox deadline") from exc
            raise
        finally:
            if container_id and _CONTAINER_ID_RE.fullmatch(container_id):
                try:
                    removed = subprocess.run(
                        [self.docker_executable, "rm", "-f", container_id],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=False,
                    )
                    if removed.returncode != 0:
                        cleanup_error = (removed.stderr or "container cleanup failed")[:300]
                except (OSError, subprocess.TimeoutExpired) as exc:
                    cleanup_error = type(exc).__name__
            if cleanup_error:
                # Do not silently leave a potentially still-running candidate.
                raise SandboxRunError("CONTAINER_CLEANUP_FAILED", cleanup_error)

    def _start_attached(
        self,
        container_id: str,
        timeout_seconds: int,
    ) -> tuple[bytes, int]:
        """Capture a bounded report stream, killing the container on overflow/deadline."""
        try:
            process = subprocess.Popen(
                [self.docker_executable, "start", "--attach", container_id],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
        except OSError as exc:
            raise SandboxRunError(
                "DOCKER_UNAVAILABLE", "Docker CLI is unavailable; sandbox was not executed"
            ) from exc
        output = bytearray()
        overflow = threading.Event()

        def read_output() -> None:
            assert process.stdout is not None
            while True:
                chunk = process.stdout.read(4096)
                if not chunk:
                    return
                if len(output) + len(chunk) > MAX_CONTAINER_OUTPUT_BYTES:
                    overflow.set()
                    try:
                        process.kill()
                    except OSError:
                        pass
                    return
                output.extend(chunk)

        reader = threading.Thread(target=read_output, daemon=True)
        reader.start()
        try:
            exit_code = process.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            process.kill()
            process.wait(timeout=10)
            reader.join(timeout=2)
            if process.stdout is not None:
                process.stdout.close()
            raise SandboxRunError(
                "SANDBOX_TIMEOUT", "candidate exceeded sandbox deadline"
            ) from exc
        reader.join(timeout=2)
        if reader.is_alive():
            if process.stdout is not None:
                process.stdout.close()
            reader.join(timeout=1)
            if reader.is_alive():
                raise SandboxRunError(
                    "SANDBOX_OUTPUT_READER_FAILED", "sandbox output stream did not close"
                )
        if process.stdout is not None:
            process.stdout.close()
        if overflow.is_set():
            raise SandboxRunError(
                "SANDBOX_OUTPUT_LIMIT", "candidate exceeded the bounded report output"
            )
        return bytes(output), int(exit_code)

    @staticmethod
    def _validate_report(
        report: object,
        *,
        sensor_id: str,
        image_digest: str,
        recovery_digest: str,
        rules_digest: str,
        exit_code: int | None = None,
    ) -> dict[str, Any]:
        if not isinstance(report, dict):
            raise SandboxRunError("INVALID_SANDBOX_REPORT", "sandbox report must be an object")
        if (
            report.get("sandbox_profile") != sensor_id
            or report.get("recovery_sha256") != recovery_digest
            or report.get("fsm_rules_sha256") != rules_digest
            or report.get("status") not in {"PASS", "FAIL"}
            or type(report.get("passed")) is not int
            or report["passed"] < 0
            or type(report.get("failed")) is not int
            or report["failed"] < 0
            or type(report.get("skipped")) is not int
            or report["skipped"] != 0
        ):
            raise SandboxRunError(
                "SANDBOX_REPORT_MISMATCH", "sandbox report metadata or hashes do not match candidate"
            )
        if report["status"] == "PASS" and (
            report["passed"] < 1 or report["failed"] != 0 or exit_code not in (None, 0)
        ):
            raise SandboxRunError("SANDBOX_REPORT_INVALID", "passing report has failed tests")
        if report["status"] == "FAIL" and exit_code not in (None, 1):
            raise SandboxRunError("SANDBOX_REPORT_INVALID", "failing report exit code is inconsistent")
        selected = {
            "status": report["status"],
            "sandbox_profile": sensor_id,
            "image_digest": image_digest,
            "recovery_sha256": recovery_digest,
            "fsm_rules_sha256": rules_digest,
            "passed": report["passed"],
            "failed": report["failed"],
            "skipped": report["skipped"],
        }
        if isinstance(report.get("error_type"), str):
            selected["error_type"] = report["error_type"][:64]
        return selected
