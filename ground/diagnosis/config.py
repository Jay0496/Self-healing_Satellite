"""Ground-only configuration for the recovery agent.

The Gemini key is read from the ground host's root ``.env`` or process
environment. Flight/Pi processes and Grafana must not import or receive it.
"""

from __future__ import annotations

import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

from dotenv import dotenv_values

DEFAULT_MODEL = "gemini-3.5-flash-lite"
DEFAULT_TIMEOUT_SECONDS = 20.0
ALLOWED_MODES = frozenset({"live", "fixture"})


class GroundConfigurationError(ValueError):
    """Ground-agent configuration is missing or invalid."""


@dataclass(frozen=True, slots=True)
class GroundAgentSettings:
    """Runtime settings; repr intentionally never reveals the API key."""

    mode: str = "fixture"
    model: str = DEFAULT_MODEL
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    api_key: str | None = field(default=None, repr=False)

    def require_api_key(self) -> str:
        if self.mode != "live":
            raise GroundConfigurationError(
                "Gemini API key is only available in live mode"
            )
        if not self.api_key:
            raise GroundConfigurationError(
                "GEMINI_API_KEY is missing; set it in the ground host's .env "
                "or environment, or use GROUND_AGENT_MODE=fixture"
            )
        return self.api_key


def default_env_path() -> Path:
    """Return the repository-root .env path, never a path on the Pi."""
    return Path(__file__).resolve().parents[2] / ".env"


def load_ground_settings(
    *,
    env_file: str | Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> GroundAgentSettings:
    """Read .env defaults, then let the process environment override them.

    This function is deliberately ground-only. Importing it does not make an
    API request and does not print or log secret values.
    """
    path = Path(env_file) if env_file is not None else default_env_path()
    file_values: dict[str, str] = {}
    if path.is_file():
        file_values = {
            key: value
            for key, value in dotenv_values(path).items()
            if key is not None and value is not None
        }

    process_values = dict(os.environ if environ is None else environ)
    values = {**file_values, **process_values}

    raw_key = values.get("GEMINI_API_KEY", "").strip()
    api_key = raw_key or None
    default_mode = "live" if api_key else "fixture"
    mode = values.get("GROUND_AGENT_MODE", default_mode).strip().lower()
    if mode not in ALLOWED_MODES:
        raise GroundConfigurationError(
            "GROUND_AGENT_MODE must be 'live' or 'fixture'"
        )
    if mode == "live" and api_key is None:
        raise GroundConfigurationError(
            "GEMINI_API_KEY is missing; set it in the ground host's .env "
            "or environment, or use GROUND_AGENT_MODE=fixture"
        )
    if mode == "fixture":
        # A key may exist in the user's shell, but fixture mode must not retain
        # or pass it to downstream components.
        api_key = None

    model = values.get("GEMINI_MODEL", DEFAULT_MODEL).strip()
    if not model:
        raise GroundConfigurationError("GEMINI_MODEL must not be empty")

    raw_timeout = values.get(
        "GEMINI_TIMEOUT_SECONDS", str(DEFAULT_TIMEOUT_SECONDS)
    ).strip()
    try:
        timeout_seconds = float(raw_timeout)
    except ValueError as exc:
        raise GroundConfigurationError(
            "GEMINI_TIMEOUT_SECONDS must be numeric"
        ) from exc
    if not math.isfinite(timeout_seconds) or not 1 <= timeout_seconds <= 120:
        raise GroundConfigurationError(
            "GEMINI_TIMEOUT_SECONDS must be between 1 and 120"
        )

    return GroundAgentSettings(
        mode=mode,
        model=model,
        timeout_seconds=timeout_seconds,
        api_key=api_key,
    )
