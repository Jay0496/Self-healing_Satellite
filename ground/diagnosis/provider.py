"""Ground-only Gemini and deterministic fixture JSON providers."""

from __future__ import annotations

import json
from typing import Any, Protocol

from ground.diagnosis.config import GroundAgentSettings, GroundConfigurationError


class ModelProviderError(RuntimeError):
    """A model call failed without exposing request credentials or response text."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class StructuredJSONProvider(Protocol):
    mode: str

    def generate_json(self, prompt: str, schema: dict[str, Any]) -> str:
        """Return one JSON document that the caller will validate independently."""


class GeminiProvider:
    """Live Google Gen AI provider; the API key remains private to this object."""

    mode = "live"

    def __init__(
        self,
        settings: GroundAgentSettings,
        *,
        client: Any | None = None,
    ) -> None:
        if settings.mode != "live":
            raise GroundConfigurationError("GeminiProvider requires live ground-agent mode")
        api_key = settings.require_api_key()
        if client is None:
            try:
                from google import genai
            except ImportError as exc:
                raise ModelProviderError(
                    "GEMINI_SDK_MISSING: install ground/requirements.txt"
                ) from exc
            try:
                client = genai.Client(
                    api_key=api_key,
                    http_options={
                        "timeout": int(settings.timeout_seconds * 1000),
                        "api_version": "v1",
                        "retry_options": {"attempts": 1},
                    },
                )
            except Exception as exc:
                raise ModelProviderError(
                    f"GEMINI_CLIENT_INIT_FAILED:{type(exc).__name__}"
                ) from exc
        self._client = client
        self._model = settings.model
        self.model = settings.model

    def generate_json(self, prompt: str, schema: dict[str, Any]) -> str:
        try:
            response = self._client.models.generate_content(
                model=self._model,
                contents=prompt,
                config={
                    "response_mime_type": "application/json",
                    "response_schema": schema,
                    "temperature": 0.1,
                    "max_output_tokens": 4096,
                },
            )
        except Exception as exc:
            status = getattr(exc, "code", None) or getattr(exc, "status_code", None)
            if status == 429:
                reason = "GEMINI_RATE_LIMITED"
            elif "Timeout" in type(exc).__name__:
                reason = "GEMINI_REQUEST_TIMEOUT"
            elif isinstance(status, int) and status >= 500:
                reason = "GEMINI_SERVICE_UNAVAILABLE"
            else:
                reason = f"GEMINI_REQUEST_FAILED:{type(exc).__name__}"
            raise ModelProviderError(reason) from exc
        text = getattr(response, "text", None)
        if not isinstance(text, str) or not text.strip():
            raise ModelProviderError("GEMINI_EMPTY_RESPONSE")
        if len(text.encode("utf-8")) > 512_000:
            raise ModelProviderError("GEMINI_RESPONSE_TOO_LARGE")
        return text

    def close(self) -> None:
        close = getattr(self._client, "close", None)
        if callable(close):
            close()


class FixtureProvider:
    """Offline deterministic author used by unit and mock-hardware acceptance tests."""

    mode = "fixture"
    model = "fixture-template-v1"
    _TARGET_MARKER = "TRUSTED_TARGET_RULE_JSON:\n"

    def __init__(self, responses: list[str] | None = None) -> None:
        self._responses = list(responses or [])
        self.calls: list[dict[str, Any]] = []

    def generate_json(self, prompt: str, schema: dict[str, Any]) -> str:
        self.calls.append({"prompt": prompt, "schema": schema})
        if self._responses:
            return self._responses.pop(0)
        marker_index = prompt.rfind(self._TARGET_MARKER)
        if marker_index < 0:
            raise ModelProviderError("FIXTURE_TARGET_RULE_MISSING")
        target_text = prompt[marker_index + len(self._TARGET_MARKER):].splitlines()[0]
        try:
            target = json.loads(target_text)
        except (json.JSONDecodeError, TypeError) as exc:
            raise ModelProviderError("FIXTURE_TARGET_RULE_INVALID") from exc
        expected = {
            "sensor_id", "physical_fault_id", "bundle_id", "recovery_entrypoint",
            "max_attempts", "verify_samples", "execution_timeout_seconds",
            "verification_timeout_seconds",
        }
        if not isinstance(target, dict) or set(target) != expected:
            raise ModelProviderError("FIXTURE_TARGET_RULE_INVALID")
        response = {
            **target,
            "source_code": (
                "def recover(context, sensor_adapter):\n"
                "    snapshot = context['pre_fault_snapshot']\n"
                "    sensor_id = context['sensor_id']\n"
                "    register = snapshot['register']\n"
                "    original = snapshot['original_value']\n"
                "    current = sensor_adapter.read_register(sensor_id, register)\n"
                "    if current != original:\n"
                "        sensor_adapter.write_register(sensor_id, register, original)\n"
                "    return {'status': 'COMPLETED'}\n"
            ),
            "rationale": "OFFLINE_FIXTURE: restore the controlled pre-fault register snapshot.",
        }
        return json.dumps(response, allow_nan=False, separators=(",", ":"), sort_keys=True)

    def close(self) -> None:
        return None


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def parse_model_json(response: str) -> dict[str, Any]:
    if not isinstance(response, str) or not response.strip():
        raise ModelProviderError("MODEL_RESPONSE_EMPTY")
    try:
        parsed = json.loads(response, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ModelProviderError("MODEL_RESPONSE_INVALID_JSON") from exc
    if not isinstance(parsed, dict):
        raise ModelProviderError("MODEL_RESPONSE_NOT_OBJECT")
    return parsed
