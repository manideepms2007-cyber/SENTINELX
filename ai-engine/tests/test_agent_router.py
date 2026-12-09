"""Tests for Free-First Multi-Provider AI Agent Router & Cost-Guard Failover."""

from __future__ import annotations

import json
import urllib.error
from io import BytesIO

import pytest
from sentinelx_ai import (
    answer_copilot_chat,
    invoke_free_first_agent,
    list_agent_providers,
)


class _FakeHttpResponse:
    def __init__(self, body: dict[str, object]) -> None:
        self._buf = BytesIO(json.dumps(body).encode("utf-8"))

    def __enter__(self) -> _FakeHttpResponse:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:  # noqa: ANN001
        return None

    def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)


def test_list_agent_providers_covers_all_requested_engines_without_leaking_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-super-secret-value-123")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-deepseek-secret-456")
    providers = {p["provider_id"]: p for p in list_agent_providers()}

    expected = {
        "ollama",
        "gemini",
        "nvidia",
        "groq",
        "openrouter",
        "deepseek",
        "qwen",
        "kimi",
        "perplexity",
        "claude",
        "openai",
    }
    assert expected.issubset(set(providers.keys()))
    assert providers["nvidia"]["configured"] is True
    assert providers["nvidia"]["is_free_tier"] is True
    assert providers["gemini"]["is_free_tier"] is True
    assert providers["claude"]["is_free_tier"] is False
    assert "nvapi-super-secret-value-123" not in json.dumps(providers)
    assert "sk-deepseek-secret-456" not in json.dumps(providers)


def test_free_only_skips_paid_providers_and_fails_over_gracefully(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    monkeypatch.delenv("QWEN_API_KEY", raising=False)
    monkeypatch.delenv("DASHSCOPE_API_KEY", raising=False)
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    monkeypatch.delenv("SENTINELX_ENABLE_OLLAMA", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-paid-openai")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-paid")
    monkeypatch.setenv("KIMI_API_KEY", "sk-kimi-paid")
    monkeypatch.setenv("PERPLEXITY_API_KEY", "pplx-paid")

    # With free_only=True and only paid keys set, router stays unconfigured honestly
    skipped_paid = invoke_free_first_agent("Summarize SQLi fix", free_only=True)
    assert skipped_paid.text is None
    assert skipped_paid.provider_id == "none"
    assert skipped_paid.cost_tier == "UNCONFIGURED"
    assert skipped_paid.provider_status == "NO_LIVE_PROVIDER_CONFIGURED"
    assert skipped_paid.attempted_providers == ()

    # Add free Gemini + NVIDIA keys, simulate Gemini 429 rate-limit -> failover to NVIDIA NIM
    monkeypatch.setenv("GEMINI_API_KEY", "gem-free-test")
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-free-test")
    called_urls: list[str] = []

    def _mock_urlopen(req, timeout=8.0):  # noqa: ANN001, ARG001
        url = req.full_url
        called_urls.append(url)
        if "generativelanguage.googleapis.com" in url:
            raise urllib.error.HTTPError(url, 429, "Rate limit", {}, None)
        if "integrate.api.nvidia.com" in url:
            return _FakeHttpResponse(
                {"choices": [{"message": {"content": "Parameterize SQL query via %s."}}]}
            )
        if "api.anthropic.com" in url:
            return _FakeHttpResponse(
                {"content": [{"text": "Claude verified input sanitization."}]}
            )
        raise AssertionError(f"Unexpected provider URL called: {url}")

    monkeypatch.setattr("urllib.request.urlopen", _mock_urlopen)

    chat_res = answer_copilot_chat(
        message="Analyze threats for my project",
        project_key="FREE_LAB",
        free_only=True,
    )
    assert chat_res["agent_provider"] == "nvidia"
    assert chat_res["agent_cost_tier"] == "FREE_TIER"
    assert chat_res["mode"] == "LIVE_LLM:NVIDIA"
    assert chat_res["llm_evaluated"] is True
    assert chat_res["attempted_providers"] == ["gemini", "nvidia"]
    assert "gemini" in chat_res["provider_errors"]
    assert "429" in chat_res["provider_errors"]["gemini"]
    assert "Parameterize SQL query via %s." in chat_res["reply"]

    # Explicit BYOK Claude invocation when free_only=False
    claude_res = invoke_free_first_agent(
        "Check auth header",
        preferred_provider="claude",
        free_only=False,
    )
    assert claude_res.provider_id == "claude"
    assert claude_res.cost_tier == "BYOK_PAID"
    assert claude_res.text == "Claude verified input sanitization."
