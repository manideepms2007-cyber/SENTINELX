"""Free-cost-first multi-provider AI agent router with zero-lock-in HTTP adapters."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field


def _redact_url_keys(text: str) -> str:
    return re.sub(r"([?&]key=)[^&\s]+", r"\1[REDACTED]", text)


def _format_provider_error(exc: Exception) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        body = ""
        try:
            if exc.fp is not None:
                body = exc.read(512).decode("utf-8", errors="replace").strip()
        except OSError:
            body = ""
        msg = f"HTTP {exc.code} {exc.reason or ''}".strip()
        if body:
            msg = f"{msg}: {body[:160]}"
        return _redact_url_keys(msg)
    return _redact_url_keys(str(exc) or exc.__class__.__name__)


@dataclass(frozen=True)
class AgentProviderSpec:
    """Metadata describing an AI provider adapter, free-tier policy, and endpoint format."""

    provider_id: str
    display_name: str
    cost_tier: str  # LOCAL_FREE | FREE_TIER | PROMO_TRIAL | BYOK_PAID
    env_keys: tuple[str, ...]
    default_model: str
    model_env_key: str
    base_url: str
    base_url_env_key: str | None
    api_style: str  # gemini | openai | anthropic
    free_quota_note: str
    signup_url: str
    requires_api_key: bool = True


PROVIDER_CATALOG: tuple[AgentProviderSpec, ...] = (
    AgentProviderSpec(
        provider_id="ollama",
        display_name="Ollama Local (Open-Weights)",
        cost_tier="LOCAL_FREE",
        env_keys=("OLLAMA_MODEL", "SENTINELX_ENABLE_OLLAMA"),
        default_model="qwen2.5-coder:7b",
        model_env_key="OLLAMA_MODEL",
        base_url="http://127.0.0.1:11434/v1/chat/completions",
        base_url_env_key="OLLAMA_BASE_URL",
        api_style="openai",
        free_quota_note="100% free, unlimited & offline on local CPU/GPU.",
        signup_url="https://ollama.com",
        requires_api_key=False,
    ),
    AgentProviderSpec(
        provider_id="gemini",
        display_name="Google Gemini (AI Studio)",
        cost_tier="FREE_TIER",
        env_keys=("GEMINI_API_KEY",),
        default_model="gemini-2.0-flash",
        model_env_key="GEMINI_MODEL",
        base_url="https://generativelanguage.googleapis.com/v1beta/models",
        base_url_env_key=None,
        api_style="gemini",
        free_quota_note="Free tier without card on Flash / Flash-Lite / Gemma models.",
        signup_url="https://aistudio.google.com/apikey",
    ),
    AgentProviderSpec(
        provider_id="nvidia",
        display_name="NVIDIA NIM (DeepSeek / Qwen / Llama)",
        cost_tier="FREE_TIER",
        env_keys=("NVIDIA_API_KEY",),
        default_model="meta/llama-3.3-70b-instruct",
        model_env_key="NVIDIA_MODEL",
        base_url="https://integrate.api.nvidia.com/v1/chat/completions",
        base_url_env_key="NVIDIA_BASE_URL",
        api_style="openai",
        free_quota_note="Free prototyping tier (~40 RPM) hosting Nemotron, DeepSeek & Qwen.",
        signup_url="https://build.nvidia.com",
    ),
    AgentProviderSpec(
        provider_id="groq",
        display_name="Groq LPU (Llama / Qwen)",
        cost_tier="FREE_TIER",
        env_keys=("GROQ_API_KEY",),
        default_model="llama-3.3-70b-versatile",
        model_env_key="GROQ_MODEL",
        base_url="https://api.groq.com/openai/v1/chat/completions",
        base_url_env_key="GROQ_BASE_URL",
        api_style="openai",
        free_quota_note="Free tier (~30 RPM / 1K RPD, 8K TPM cap) for fast open models.",
        signup_url="https://console.groq.com",
    ),
    AgentProviderSpec(
        provider_id="openrouter",
        display_name="OpenRouter (:free Gateway)",
        cost_tier="FREE_TIER",
        env_keys=("OPENROUTER_API_KEY",),
        default_model="deepseek/deepseek-chat-v3-0324:free",
        model_env_key="OPENROUTER_MODEL",
        base_url="https://openrouter.ai/api/v1/chat/completions",
        base_url_env_key="OPENROUTER_BASE_URL",
        api_style="openai",
        free_quota_note="Unified $0 `:free` models (20 RPM / 50 RPD without top-up).",
        signup_url="https://openrouter.ai",
    ),
    AgentProviderSpec(
        provider_id="deepseek",
        display_name="DeepSeek Direct (V3 / Reasoner)",
        cost_tier="PROMO_TRIAL",
        env_keys=("DEEPSEEK_API_KEY",),
        default_model="deepseek-chat",
        model_env_key="DEEPSEEK_MODEL",
        base_url="https://api.deepseek.com/chat/completions",
        base_url_env_key="DEEPSEEK_BASE_URL",
        api_style="openai",
        free_quota_note="Initial free signup tokens on direct API; $0 via NIM/OpenRouter/Ollama.",
        signup_url="https://platform.deepseek.com",
    ),
    AgentProviderSpec(
        provider_id="qwen",
        display_name="Alibaba Qwen (DashScope)",
        cost_tier="PROMO_TRIAL",
        env_keys=("QWEN_API_KEY", "DASHSCOPE_API_KEY"),
        default_model="qwen-plus",
        model_env_key="QWEN_MODEL",
        base_url="https://dashscope-intl.aliyuncs.com/compatible-mode/v1/chat/completions",
        base_url_env_key="QWEN_BASE_URL",
        api_style="openai",
        free_quota_note=(
            "1M promo tokens/model on DashScope; $0 open weights via NIM/Groq/Ollama."
        ),
        signup_url="https://modelstudio.console.alibabacloud.com",
    ),
    AgentProviderSpec(
        provider_id="kimi",
        display_name="Moonshot Kimi",
        cost_tier="BYOK_PAID",
        env_keys=("KIMI_API_KEY", "MOONSHOT_API_KEY"),
        default_model="kimi-k2-0711-preview",
        model_env_key="KIMI_MODEL",
        base_url="https://api.moonshot.ai/v1/chat/completions",
        base_url_env_key="KIMI_BASE_URL",
        api_style="openai",
        free_quota_note=(
            "Direct API requires prepaid balance; open weights may appear via :free gateways."
        ),
        signup_url="https://platform.moonshot.ai",
    ),
    AgentProviderSpec(
        provider_id="perplexity",
        display_name="Perplexity Sonar",
        cost_tier="BYOK_PAID",
        env_keys=("PERPLEXITY_API_KEY",),
        default_model="sonar",
        model_env_key="PERPLEXITY_MODEL",
        base_url="https://api.perplexity.ai/chat/completions",
        base_url_env_key="PERPLEXITY_BASE_URL",
        api_style="openai",
        free_quota_note="Developer API requires paid/Pro credits (search-grounded synthesis).",
        signup_url="https://www.perplexity.ai/settings/api",
    ),
    AgentProviderSpec(
        provider_id="claude",
        display_name="Anthropic Claude",
        cost_tier="BYOK_PAID",
        env_keys=("ANTHROPIC_API_KEY",),
        default_model="claude-3-5-sonnet-latest",
        model_env_key="ANTHROPIC_MODEL",
        base_url="https://api.anthropic.com/v1/messages",
        base_url_env_key="ANTHROPIC_BASE_URL",
        api_style="anthropic",
        free_quota_note="BYOK Anthropic Messages API (requires trial or prepaid credit balance).",
        signup_url="https://console.anthropic.com",
    ),
    AgentProviderSpec(
        provider_id="openai",
        display_name="OpenAI / Custom Gateway",
        cost_tier="BYOK_PAID",
        env_keys=("OPENAI_API_KEY",),
        default_model="gpt-4o-mini",
        model_env_key="OPENAI_MODEL",
        base_url="https://api.openai.com/v1/chat/completions",
        base_url_env_key="OPENAI_BASE_URL",
        api_style="openai",
        free_quota_note="Paid API key by default; supports any free gateway via OPENAI_BASE_URL.",
        signup_url="https://platform.openai.com",
    ),
)

_PROVIDER_MAP: dict[str, AgentProviderSpec] = {p.provider_id: p for p in PROVIDER_CATALOG}
_FREE_ALLOWED_TIERS = frozenset({"LOCAL_FREE", "FREE_TIER", "PROMO_TRIAL"})


def _resolve_api_key(spec: AgentProviderSpec) -> str:
    if not spec.requires_api_key:
        enabled = os.getenv("SENTINELX_ENABLE_OLLAMA", "").strip().lower() == "true"
        has_model = bool(os.getenv("OLLAMA_MODEL", "").strip())
        has_url = bool(os.getenv("OLLAMA_BASE_URL", "").strip())
        return "ollama-local" if (enabled or has_model or has_url) else ""
    for key_name in spec.env_keys:
        val = os.getenv(key_name, "").strip()
        if val and not val.startswith("CHANGE_ME"):
            return val
    return ""


def _resolve_model(spec: AgentProviderSpec) -> str:
    return os.getenv(spec.model_env_key, "").strip() or spec.default_model


def _resolve_endpoint_url(spec: AgentProviderSpec) -> str:
    if spec.base_url_env_key:
        custom = os.getenv(spec.base_url_env_key, "").strip()
        if custom:
            if spec.api_style == "openai" and not custom.endswith("/chat/completions"):
                return custom.rstrip("/") + "/chat/completions"
            return custom
    return spec.base_url


def _effective_cost_tier(spec: AgentProviderSpec) -> str:
    # OpenAI adapter pointing to a custom local/free gateway is treated as FREE_TIER
    if spec.provider_id == "openai" and os.getenv("OPENAI_BASE_URL", "").strip():
        return "FREE_TIER"
    return spec.cost_tier


def list_agent_providers() -> list[dict[str, object]]:
    """Lists all supported AI agents, cost tiers, and masked env readiness (no secrets)."""
    items: list[dict[str, object]] = []
    for spec in PROVIDER_CATALOG:
        key_present = bool(_resolve_api_key(spec))
        tier = _effective_cost_tier(spec)
        items.append(
            {
                "provider_id": spec.provider_id,
                "display_name": spec.display_name,
                "cost_tier": tier,
                "is_free_tier": tier in _FREE_ALLOWED_TIERS,
                "configured": key_present,
                "model": _resolve_model(spec),
                "env_vars": list(spec.env_keys),
                "free_quota_note": spec.free_quota_note,
                "signup_url": spec.signup_url,
            }
        )
    return items


def _call_provider(
    spec: AgentProviderSpec,
    api_key: str,
    model: str,
    prompt: str,
    *,
    system_prompt: str,
    timeout_s: float,
) -> str | None:
    if spec.api_style == "gemini":
        url = f"{spec.base_url}/{model}:generateContent?key={api_key}"
        payload = json.dumps(
            {
                "contents": [
                    {"parts": [{"text": f"{system_prompt}\n\n{prompt}"}]}
                ]
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            doc = json.loads(resp.read(1024 * 1024).decode("utf-8", errors="replace"))
            candidates = doc.get("candidates") or []
            if candidates:
                parts = candidates[0].get("content", {}).get("parts") or []
                if parts and isinstance(parts[0].get("text"), str):
                    return parts[0]["text"].strip()
        return None

    if spec.api_style == "anthropic":
        url = _resolve_endpoint_url(spec)
        payload = json.dumps(
            {
                "model": model,
                "max_tokens": 512,
                "system": system_prompt,
                "messages": [{"role": "user", "content": prompt}],
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            doc = json.loads(resp.read(1024 * 1024).decode("utf-8", errors="replace"))
            content_blocks = doc.get("content") or []
            if content_blocks and isinstance(content_blocks[0].get("text"), str):
                return content_blocks[0]["text"].strip()
        return None

    # Standard OpenAI-compatible Chat Completions (NVIDIA NIM, Groq, OpenRouter,
    # Ollama, DeepSeek, Qwen, Kimi, Perplexity, OpenAI)
    url = _resolve_endpoint_url(spec)
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
    }
    if spec.provider_id == "openrouter":
        headers["HTTP-Referer"] = "https://github.com/sentinelx"
        headers["X-Title"] = "SentinelX AI Engine"
    payload = json.dumps(
        {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.2,
            "max_tokens": 512,
        }
    ).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        doc = json.loads(resp.read(1024 * 1024).decode("utf-8", errors="replace"))
        choices = doc.get("choices") or []
        if choices:
            content = choices[0].get("message", {}).get("content")
            if isinstance(content, str):
                return content.strip()
    return None


@dataclass(frozen=True)
class AgentRouterResult:
    """Structured outcome from the free-first multi-agent invocation cascade."""

    text: str | None
    provider_id: str
    model: str | None
    cost_tier: str
    attempted_providers: tuple[str, ...]
    provider_status: str = "NO_LIVE_PROVIDER_CONFIGURED"
    attempted_errors: dict[str, str] = field(default_factory=dict)


def invoke_free_first_agent(
    prompt: str,
    *,
    preferred_provider: str = "auto",
    free_only: bool = True,
    timeout_s: float = 8.0,
    system_prompt: str = (
        "You are SentinelX Security & QA Copilot. Provide concise, evidence-grounded guidance."
    ),
) -> AgentRouterResult:
    """Routes AI enrichment across configured providers, prioritizing $0/free tiers first."""
    pref = (preferred_provider or "auto").strip().lower()
    ordered_specs: list[AgentProviderSpec] = list(PROVIDER_CATALOG)
    if pref != "auto" and pref in _PROVIDER_MAP:
        chosen = _PROVIDER_MAP[pref]
        ordered_specs = [chosen] + [p for p in PROVIDER_CATALOG if p.provider_id != pref]

    attempted: list[str] = []
    attempted_errors: dict[str, str] = {}
    for spec in ordered_specs:
        tier = _effective_cost_tier(spec)
        if free_only and tier not in _FREE_ALLOWED_TIERS:
            continue
        api_key = _resolve_api_key(spec)
        if not api_key:
            continue
        model = _resolve_model(spec)
        attempted.append(spec.provider_id)
        try:
            reply_text = _call_provider(
                spec,
                api_key,
                model,
                prompt,
                system_prompt=system_prompt,
                timeout_s=timeout_s,
            )
            if reply_text:
                return AgentRouterResult(
                    text=reply_text,
                    provider_id=spec.provider_id,
                    model=model,
                    cost_tier=tier,
                    attempted_providers=tuple(attempted),
                    provider_status="LIVE_LLM_RESPONSE",
                    attempted_errors=attempted_errors,
                )
            attempted_errors[spec.provider_id] = "Provider returned empty response body"
        except (
            urllib.error.URLError,
            TimeoutError,
            OSError,
            ValueError,
            json.JSONDecodeError,
        ) as exc:
            attempted_errors[spec.provider_id] = _format_provider_error(exc)
            continue

    if attempted:
        return AgentRouterResult(
            text=None,
            provider_id="none",
            model=None,
            cost_tier="LIVE_PROVIDER_FAILED",
            attempted_providers=tuple(attempted),
            provider_status="ALL_ATTEMPTED_PROVIDERS_FAILED",
            attempted_errors=attempted_errors,
        )

    return AgentRouterResult(
        text=None,
        provider_id="none",
        model=None,
        cost_tier="UNCONFIGURED",
        attempted_providers=tuple(attempted),
        provider_status="NO_LIVE_PROVIDER_CONFIGURED",
        attempted_errors=attempted_errors,
    )
