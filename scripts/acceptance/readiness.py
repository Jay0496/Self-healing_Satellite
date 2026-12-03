"""Preflight readiness checks shared by acceptance and the final demo."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

READINESS_SCHEMA_VERSION = 1


class ReadinessError(RuntimeError):
    """One or more required readiness checks failed before injection."""

    def __init__(self, failures: Iterable[str]) -> None:
        self.failures = tuple(failures)
        super().__init__("readiness failed: " + ", ".join(self.failures))


@dataclass(frozen=True, slots=True)
class ReadinessCheck:
    name: str
    ok: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "ok": self.ok, "detail": self.detail}


def _check(name: str, ok: bool, detail: str) -> ReadinessCheck:
    return ReadinessCheck(name=name, ok=bool(ok), detail=str(detail)[:300])


def build_readiness_checks(
    status: Mapping[str, Any] | None,
    *,
    sensor_id: str,
    physical_fault_id: str | None,
    expected_commit: str | None = None,
    expected_software_version: str | None = None,
    require_test_profile: bool = False,
    require_injector_armed: bool = False,
    require_no_active_faults: bool = False,
    require_active_bundle: bool = False,
    forbid_active_bundle: bool = False,
    require_tailnet: bool = False,
    require_broker: bool = False,
) -> tuple[ReadinessCheck, ...]:
    """Return every pre-injection check; callers fail on any false result."""
    checks: list[ReadinessCheck] = []
    if not isinstance(status, Mapping):
        return (_check("pi_status_available", False, "Pi status report is missing"),)

    checks.append(
        _check(
            "pi_status_schema",
            status.get("schema_version") == READINESS_SCHEMA_VERSION
            and status.get("role") == "pi",
            "Pi status schema/role must match the acceptance contract",
        )
    )
    probe = status.get("probe")
    checks.append(
        _check(
            "pi_probe_healthy",
            status.get("probe_healthy") is True
            and isinstance(probe, Mapping)
            and probe.get("status") == "HEALTHY",
            "selected sensor must be healthy before fault injection",
        )
    )
    checks.append(
        _check(
            "pi_probe_sensor",
            isinstance(probe, Mapping) and probe.get("sensor_id") == sensor_id,
            f"probe must target {sensor_id}",
        )
    )
    if expected_commit is not None:
        checks.append(
            _check(
                "pi_commit",
                status.get("git_commit") == expected_commit,
                "host and Pi software commits must match",
            )
        )
    if expected_software_version is not None:
        checks.append(
            _check(
                "pi_software_version",
                status.get("software_version") == expected_software_version,
                "host and Pi software versions must match",
            )
        )
    if require_test_profile:
        injector = status.get("injector")
        checks.append(
            _check(
                "pi_injector_test_profile",
                isinstance(injector, Mapping) and injector.get("test_profile") is True,
                "injector service must be started in its lab-test profile",
            )
        )
    if require_injector_armed:
        injector = status.get("injector")
        checks.append(
            _check(
                "pi_injector_armed",
                isinstance(injector, Mapping) and injector.get("armed") is True,
                "injector key must be present (the value is never reported)",
            )
        )
    if require_no_active_faults:
        checks.append(
            _check(
                "pi_no_active_faults",
                status.get("active_faults") == [],
                "an acceptance run must start without an unresolved injected fault",
            )
        )
    active = status.get("active_bundle")
    if require_active_bundle:
        matches = (
            isinstance(active, Mapping)
            and active.get("sensor_id") == sensor_id
            and active.get("physical_fault_id") == physical_fault_id
        )
        checks.append(
            _check(
                "pi_known_bundle",
                matches,
                "known scenario requires an active bundle for the selected sensor/fault",
            )
        )
    if forbid_active_bundle:
        matches = (
            isinstance(active, Mapping)
            and active.get("sensor_id") == sensor_id
            and active.get("physical_fault_id") == physical_fault_id
        )
        checks.append(
            _check(
                "pi_unseen_has_no_bundle",
                not matches,
                "unseen scenario requires no active bundle for the selected sensor/fault",
            )
        )
    if require_tailnet:
        tailnet = status.get("tailnet")
        checks.append(
            _check(
                "pi_tailnet_configured",
                isinstance(tailnet, Mapping) and tailnet.get("host_configured") is True,
                "Pi Tailscale host must be configured",
            )
        )
    if require_broker:
        broker = status.get("broker")
        checks.append(
            _check(
                "pi_broker_reachable",
                isinstance(broker, Mapping) and broker.get("reachable") is True,
                "Pi MQTT broker must be reachable",
            )
        )
    return tuple(checks)


def require_ready(checks: Iterable[ReadinessCheck]) -> tuple[ReadinessCheck, ...]:
    """Raise once with every failed check before any fault is injected."""
    values = tuple(checks)
    failures = [check.name for check in values if not check.ok]
    if failures:
        raise ReadinessError(failures)
    return values


def check_ground_configuration(
    *,
    mode: str,
    model: str,
    api_key_present: bool,
    sandbox_image_ready: bool | None = None,
    audit_chain_ok: bool | None = None,
) -> tuple[ReadinessCheck, ...]:
    """Checks that belong to the ground host rather than the Pi."""
    checks = [
        _check(
            "ground_model_mode",
            mode in {"fixture", "live"},
            "ground agent must select fixture or live mode",
        ),
        _check(
            "ground_model_available",
            mode == "fixture" or (mode == "live" and api_key_present),
            "live mode requires GEMINI_API_KEY on the ground host only",
        ),
        _check(
            "ground_model_name",
            isinstance(model, str)
            and bool(model.strip())
            and (mode == "fixture" or model.startswith("gemini-")),
            "ground agent must use a configured Gemini model (or its named fixture)",
        ),
    ]
    if sandbox_image_ready is not None:
        checks.append(
            _check(
                "ground_sandbox_image",
                sandbox_image_ready,
                "the selected sensor sandbox image must be available",
            )
        )
    if audit_chain_ok is not None:
        checks.append(
            _check(
                "ground_audit_chain",
                audit_chain_ok,
                "the ground audit chain must verify before a run",
            )
        )
    return tuple(checks)
