from __future__ import annotations

from pathlib import Path

import pytest

from ground.diagnosis.config import (
    GroundAgentSettings,
    GroundConfigurationError,
    load_ground_settings,
)


def test_empty_env_selects_fixture_without_api_key(tmp_path: Path):
    settings = load_ground_settings(
        env_file=tmp_path / "missing.env",
        environ={},
    )

    assert settings.mode == "fixture"
    assert settings.api_key is None
    assert settings.model == "gemini-3.5-flash-lite"


def test_env_file_reads_key_but_repr_does_not_expose_it(tmp_path: Path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "GEMINI_API_KEY=secret-test-value\n"
        "GEMINI_MODEL=gemini-3.5-flash-lite\n"
        "GEMINI_TIMEOUT_SECONDS=15\n",
        encoding="utf-8",
    )

    settings = load_ground_settings(env_file=env_file, environ={})

    assert settings.mode == "live"
    assert settings.require_api_key() == "secret-test-value"
    assert settings.timeout_seconds == 15
    assert "secret-test-value" not in repr(settings)


def test_environment_overrides_env_file(tmp_path: Path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "GEMINI_API_KEY=file-key\n"
        "GEMINI_MODEL=gemini-3.5-flash-lite\n",
        encoding="utf-8",
    )

    settings = load_ground_settings(
        env_file=env_file,
        environ={
            "GEMINI_API_KEY": "process-key",
            "GROUND_AGENT_MODE": "live",
        },
    )

    assert settings.require_api_key() == "process-key"


def test_explicit_live_mode_requires_key(tmp_path: Path):
    env_file = tmp_path / ".env"
    env_file.write_text("GROUND_AGENT_MODE=live\n", encoding="utf-8")

    with pytest.raises(GroundConfigurationError, match="GEMINI_API_KEY"):
        load_ground_settings(env_file=env_file, environ={})


def test_fixture_mode_does_not_return_a_configured_key(tmp_path: Path):
    settings = load_ground_settings(
        env_file=tmp_path / "missing.env",
        environ={
            "GROUND_AGENT_MODE": "fixture",
            "GEMINI_API_KEY": "ignored-in-fixture-mode",
        },
    )

    assert settings.mode == "fixture"
    assert settings.api_key is None
    with pytest.raises(GroundConfigurationError, match="live mode"):
        settings.require_api_key()


@pytest.mark.parametrize("value", ["nan", "inf", "0", "121", "not-a-number"])
def test_invalid_timeout_is_rejected(tmp_path: Path, value: str):
    with pytest.raises(GroundConfigurationError, match="GEMINI_TIMEOUT_SECONDS"):
        load_ground_settings(
            env_file=tmp_path / "missing.env",
            environ={"GEMINI_TIMEOUT_SECONDS": value},
        )


def test_blank_template_key_is_not_a_live_key():
    settings = GroundAgentSettings(mode="fixture", api_key=None)

    assert settings.mode == "fixture"
    with pytest.raises(GroundConfigurationError, match="live mode"):
        settings.require_api_key()
