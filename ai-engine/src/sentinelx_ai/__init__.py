"""SentinelX AI Intelligence, Threat Correlation, Code Fix, and Optimizer engine."""

from sentinelx_ai.baseline import SeverityBand, classify_cvss_band
from sentinelx_ai.code_fixer import detect_language, generate_code_fix
from sentinelx_ai.code_optimizer import optimize_code
from sentinelx_ai.copilot_chat import answer_copilot_chat
from sentinelx_ai.threat_intel import analyze_threats

__all__ = [
    "SeverityBand",
    "analyze_threats",
    "answer_copilot_chat",
    "classify_cvss_band",
    "detect_language",
    "generate_code_fix",
    "optimize_code",
]
