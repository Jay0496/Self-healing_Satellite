"""Run one verified, installed recovery bundle at its fixed path.

The FSM never imports or executes a model-selected path. This executor reloads
and re-verifies the retained bundle through :class:`BundleInstaller`, resolves
the signed ``recovery/<sensor_id>/recover.py`` entrypoint under the approved
bundle directory, and runs it in a separate isolated process with a deadline.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
from pathlib import Path, PurePosixPath
from typing import Any, Mapping

from flight.fsm.bundle_installer import BundleInstallError, BundleInstaller
from flight.fsm.policy import RecoveryRule

MAX_CONTEXT_BYTES = 256_000
MAX_OUTPUT_BYTES = 64_000
MAX_RESULT_BYTES = 16_000
MAX_TIMEOUT_SECONDS = 10.0
_RESULT_PREFIX = "RECOVERY_RESULT="


class RecoveryExecutionError(RuntimeError):
    """A verified recovery module could not be launched or returned no result."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


class FixedPathRecoveryExecutor:
    """Regression-safe executor for approved bundles.

    ``adapter_mode="mock"`` exists only for the isolated simulated acceptance
    harness; the production edge must use the default hardware adapter.
    """

    def __init__(
        self,
        installer: BundleInstaller,
        *,
        python_executable: str | None = None,
        adapter_mode: str = "hardware",
        mock_registers: Mapping[int, int] | None = None,
        worker_path: str | Path | None = None,
        bus_number: int = 1,
    ) -> None:
        if not callable(getattr(installer, "load_approved_bundle", None)):
            raise TypeError("installer must implement load_approved_bundle(bundle_id)")
        if adapter_mode not in {"hardware", "mock"}:
            raise ValueError("adapter_mode must be 'hardware' or 'mock'")
        if adapter_mode == "mock" and mock_registers is None:
            raise ValueError("mock adapter mode requires initial registers")
        self.installer = installer
        self.python_executable = python_executable or sys.executable
        self.adapter_mode = adapter_mode
        self.mock_registers = (
            {int(register): int(value) for register, value in mock_registers.items()}
            if mock_registers is not None
            else None
        )
        self.worker_path = Path(
            worker_path or Path(__file__).with_name("recovery_worker.py")
        ).resolve()
        self.bus_number = bus_number

    def execute(
        self,
        rule: RecoveryRule,
        context: Mapping[str, Any],
        *,
        timeout_seconds: float,
    ) -> Mapping[str, Any]:
        rule.validate()
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not 0.1 <= float(timeout_seconds) <= MAX_TIMEOUT_SECONDS
        ):
            raise RecoveryExecutionError(
                "INVALID_RECOVERY_TIMEOUT",
                f"timeout_seconds must be in [0.1, {MAX_TIMEOUT_SECONDS}]",
            )
        try:
            verified = self.installer.load_approved_bundle(rule.bundle_id)
        except BundleInstallError as exc:
            raise RecoveryExecutionError(exc.reason, str(exc)) from exc
        if (
            verified.rule.bundle_id != rule.bundle_id
            or verified.rule.sensor_id != rule.sensor_id
            or verified.rule.physical_fault_id != rule.physical_fault_id
            or verified.rule.recovery_entrypoint != rule.recovery_entrypoint
        ):
            raise RecoveryExecutionError(
                "RECOVERY_RULE_MISMATCH",
                "active FSM rule does not match the verified installed bundle",
            )
        source_path = self._fixed_source_path(
            Path(verified.directory),
            verified.rule.recovery_entrypoint,
        )
        context_json = self._context_json(context)
        timeout = float(timeout_seconds)

        with tempfile.TemporaryDirectory(prefix="g29-recovery-") as workspace:
            command = [
                self.python_executable,
                "-I",
                str(self.worker_path),
                "--source",
                str(source_path),
                "--sensor-id",
                verified.rule.sensor_id,
                "--context",
                context_json,
                "--adapter-mode",
                self.adapter_mode,
                "--bus",
                str(self.bus_number),
            ]
            mock_state_path = None
            if self.adapter_mode == "mock":
                mock_state_path = Path(workspace) / "mock_state.json"
                mock_state_path.write_text(
                    json.dumps(
                        {
                            "registers": {
                                str(register): value
                                for register, value in (self.mock_registers or {}).items()
                            }
                        },
                        allow_nan=False,
                        separators=(",", ":"),
                        sort_keys=True,
                    ),
                    encoding="utf-8",
                )
                command.extend(["--mock-state", str(mock_state_path)])
            return self._spawn(command, cwd=workspace, timeout=timeout)

    @staticmethod
    def _fixed_source_path(directory: Path, entrypoint: str) -> Path:
        expected = PurePosixPath("recovery")
        relative = PurePosixPath(entrypoint)
        if (
            relative.is_absolute()
            or ".." in relative.parts
            or len(relative.parts) != 3
            or relative.parts[0] != expected.as_posix()
            or relative.name != "recover.py"
        ):
            raise RecoveryExecutionError(
                "RECOVERY_PATH_INVALID", "signed entrypoint is not a fixed recovery path"
            )
        root = directory.resolve()
        path = directory.joinpath(*relative.parts)
        if path.is_symlink():
            raise RecoveryExecutionError(
                "RECOVERY_PATH_SYMLINK", "recovery entrypoint cannot be a symbolic link"
            )
        try:
            resolved = path.resolve(strict=True)
        except OSError as exc:
            raise RecoveryExecutionError(
                "RECOVERY_SOURCE_MISSING", "recovery entrypoint is unavailable"
            ) from exc
        if root not in resolved.parents or not resolved.is_file():
            raise RecoveryExecutionError(
                "RECOVERY_PATH_ESCAPE", "recovery entrypoint is outside the approved bundle"
            )
        return resolved

    @staticmethod
    def _context_json(context: Mapping[str, Any]) -> str:
        if not isinstance(context, Mapping):
            raise RecoveryExecutionError(
                "RECOVERY_CONTEXT_INVALID", "recovery context must be a mapping"
            )
        try:
            encoded = json.dumps(
                dict(context),
                allow_nan=False,
                separators=(",", ":"),
                sort_keys=True,
            )
        except (TypeError, ValueError) as exc:
            raise RecoveryExecutionError(
                "RECOVERY_CONTEXT_INVALID", "recovery context is not JSON serializable"
            ) from exc
        if len(encoded.encode("utf-8")) > MAX_CONTEXT_BYTES:
            raise RecoveryExecutionError(
                "RECOVERY_CONTEXT_TOO_LARGE", "recovery context exceeds its size limit"
            )
        return encoded

    def _environment(self) -> dict[str, str]:
        environment = {
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONIOENCODING": "utf-8",
            "PYTHONHASHSEED": "0",
        }
        if os.name == "nt":
            for name in ("SYSTEMROOT", "TEMP", "TMP"):
                value = os.environ.get(name)
                if value:
                    environment[name] = value
        else:
            environment["PATH"] = "/usr/bin:/bin"
        return environment

    def _preexec(self) -> Any:
        if os.name == "nt":
            return None

        def limit() -> None:
            try:
                import resource

                cpu = int(MAX_TIMEOUT_SECONDS) + 1
                resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 1))
                memory = 512 * 1024 * 1024
                resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
                resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
                os.setsid()
            except Exception:
                return

        return limit

    def _spawn(
        self,
        command: list[str],
        *,
        cwd: str,
        timeout: float,
    ) -> Mapping[str, Any]:
        try:
            process = subprocess.Popen(
                command,
                cwd=cwd,
                env=self._environment(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                preexec_fn=self._preexec(),
            )
        except OSError as exc:
            raise RecoveryExecutionError(
                "RECOVERY_LAUNCH_FAILED", "recovery process could not be started"
            ) from exc

        assert process.stdout is not None
        output = bytearray()
        overflow = threading.Event()

        def read_output() -> None:
            while True:
                chunk = process.stdout.read(4096)
                if not chunk:
                    return
                if len(output) + len(chunk) > MAX_OUTPUT_BYTES:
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
            exit_code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            process.kill()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            reader.join(timeout=2)
            process.stdout.close()
            raise RecoveryExecutionError(
                "RECOVERY_TIMEOUT", "recovery module exceeded its execution deadline"
            ) from exc
        reader.join(timeout=2)
        process.stdout.close()
        if reader.is_alive():
            raise RecoveryExecutionError(
                "RECOVERY_OUTPUT_READER_FAILED", "recovery output stream did not close"
            )
        if overflow.is_set():
            raise RecoveryExecutionError(
                "RECOVERY_OUTPUT_LIMIT", "recovery module exceeded the output limit"
            )

        results = [
            line[len(_RESULT_PREFIX):]
            for line in output.decode("utf-8", errors="replace").splitlines()
            if line.startswith(_RESULT_PREFIX)
        ]
        if len(results) != 1 or len(results[0].encode("utf-8")) > MAX_RESULT_BYTES:
            raise RecoveryExecutionError(
                "RECOVERY_RESULT_INVALID", "recovery must emit one bounded structured result"
            )
        try:
            result = json.loads(results[0])
        except (ValueError, RecursionError) as exc:
            raise RecoveryExecutionError(
                "RECOVERY_RESULT_INVALID", "recovery result is not valid JSON"
            ) from exc
        if not isinstance(result, dict) or result.get("status") not in {
            "COMPLETED",
            "FAILED",
        }:
            raise RecoveryExecutionError(
                "RECOVERY_RESULT_INVALID", "recovery result lacks a valid status"
            )
        if result["status"] == "COMPLETED" and exit_code != 0:
            raise RecoveryExecutionError(
                "RECOVERY_EXIT_MISMATCH", "completed recovery exited unsuccessfully"
            )
        return result
