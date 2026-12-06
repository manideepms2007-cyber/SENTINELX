"""Context-aware AI Security & QA Copilot Chatbot + optional live LLM synthesis."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from sentinelx_ai.code_fixer import generate_code_fix
from sentinelx_ai.code_optimizer import optimize_code
from sentinelx_ai.threat_intel import analyze_threats


def _optional_llm_enrichment(prompt: str) -> str | None:
    """Optionally enriches explanation when GEMINI_API_KEY or OPENAI_API_KEY is explicitly set."""
    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    if gemini_key:
        url = (
            "https://generativelanguage.googleapis.com/v1beta/models/"
            f"gemini-2.0-flash:generateContent?key={gemini_key}"
        )
        payload = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=8.0) as resp:
                doc = json.loads(resp.read(1024 * 1024).decode("utf-8", errors="replace"))
                candidates = doc.get("candidates") or []
                if candidates:
                    parts = candidates[0].get("content", {}).get("parts") or []
                    if parts and isinstance(parts[0].get("text"), str):
                        return parts[0]["text"].strip()
        except Exception:
            return None

    openai_key = os.getenv("OPENAI_API_KEY", "").strip()
    if openai_key:
        payload = json.dumps(
            {
                "model": os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.2,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            "https://api.openai.com/v1/chat/completions",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {openai_key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=8.0) as resp:
                doc = json.loads(resp.read(1024 * 1024).decode("utf-8", errors="replace"))
                choices = doc.get("choices") or []
                if choices:
                    content = choices[0].get("message", {}).get("content")
                    if isinstance(content, str):
                        return content.strip()
        except Exception:
            return None
    return None


def _select_target_finding(
    message: str,
    vulnerabilities: list[dict[str, object]],
    bugs: list[dict[str, object]],
    selected_finding_id: int | None,
) -> tuple[dict[str, object] | None, str]:
    if selected_finding_id is not None:
        for v in vulnerabilities:
            if v.get("id") == selected_finding_id:
                return v, "VULNERABILITY"
        for b in bugs:
            if b.get("id") == selected_finding_id:
                return b, "BUG"

    q = message.lower()
    for v in vulnerabilities:
        title = str(v.get("title") or "").lower()
        rule = str(v.get("rule_id") or v.get("ruleId") or "").lower()
        if (title and any(tok in q for tok in title.split()[:2])) or (rule and rule in q):
            return v, "VULNERABILITY"

    if vulnerabilities:
        return vulnerabilities[0], "VULNERABILITY"
    if bugs:
        return bugs[0], "BUG"
    return None, "NONE"


def answer_copilot_chat(
    *,
    message: str,
    project_key: str,
    target_url: str | None = None,
    vulnerabilities: list[dict[str, object]] | None = None,
    bugs: list[dict[str, object]] | None = None,
    assessments: list[dict[str, object]] | None = None,
    code_snippet: str | None = None,
    language: str | None = "auto",
    line_number: int | None = None,
    selected_finding_id: int | None = None,
    history: list[dict[str, str]] | None = None,
) -> dict[str, object]:
    """Answers security, QA, code-fix, and optimization questions grounded in workspace state."""
    vulns = vulnerabilities or []
    qa_bugs = bugs or []
    runs = assessments or []
    _ = history or []

    lower_q = message.lower()
    target_item, item_kind = _select_target_finding(message, vulns, qa_bugs, selected_finding_id)
    threat_overview = analyze_threats(
        project_key=project_key,
        target_url=target_url,
        vulnerabilities=vulns,
        bugs=qa_bugs,
        assessments=runs,
        code_snippet=code_snippet,
    )

    is_optimize = any(
        k in lower_q
        for k in ("optimiz", "performance", "speed", "faster", "complexity", "refactor")
    )
    is_fix = any(
        k in lower_q
        for k in ("fix", "patch", "remediat", "resolve", "error line", "repair", "solve")
    )
    is_threat = any(
        k in lower_q
        for k in ("threat", "risk", "attack", "danger", "posture", "summary", "critical")
    )

    code_fix_res: dict[str, object] | None = None
    optimization_res: dict[str, object] | None = None
    referenced_ids: list[str] = []

    if is_optimize and (code_snippet or (target_item and target_item.get("code_snippet"))):
        source_code = code_snippet or str(
            target_item.get("code_snippet") or target_item.get("codeSnippet") or ""
        )
        optimization_res = optimize_code(
            code=source_code,
            language=language,
            file_path=(
                str(target_item.get("file_path") or target_item.get("filePath"))
                if target_item and (target_item.get("file_path") or target_item.get("filePath"))
                else None
            ),
        )
        intent = "CODE_OPTIMIZATION"
        reply = (
            f"### AI Code Optimization Summary ({optimization_res['language']})\n"
            f"- **Complexity Shift**: `{optimization_res['estimated_complexity_before']}` -> "
            f"`{optimization_res['estimated_complexity_after']}`\n"
            f"- **Overview**: {optimization_res['speedup_summary']}\n\n"
            "Review the generated optimized code and unified diff below, then run regression tests."
        )
    elif is_fix:
        source_code = code_snippet or (
            str(target_item.get("code_snippet") or target_item.get("codeSnippet") or "")
            if target_item
            else ""
        )
        code_fix_res = generate_code_fix(
            code=source_code,
            language=language,
            rule_id=(
                str(target_item.get("rule_id") or target_item.get("ruleId") or "")
                if target_item
                else None
            ),
            cwe_id=(
                str(target_item.get("cwe_id") or target_item.get("cweId") or "")
                if target_item
                else None
            ),
            title=str(target_item.get("title") or "Code Fix") if target_item else "Code Fix",
            file_path=(
                str(target_item.get("file_path") or target_item.get("filePath"))
                if target_item and (target_item.get("file_path") or target_item.get("filePath"))
                else None
            ),
            line_number=(
                line_number
                or (
                    int(target_item.get("line_number") or target_item.get("lineNumber") or 1)
                    if target_item
                    and (target_item.get("line_number") or target_item.get("lineNumber"))
                    else None
                )
            ),
            endpoint_url=(
                str(target_item.get("endpoint_url") or target_item.get("endpointUrl"))
                if target_item
                and (target_item.get("endpoint_url") or target_item.get("endpointUrl"))
                else target_url
            ),
        )
        if target_item and target_item.get("id") is not None:
            referenced_ids.append(f"{item_kind}#{target_item['id']}")
        intent = "CODE_FIX"
        reply = (
            f"### Targeted AI Fix (Line {code_fix_res['error_line_number']})\n"
            f"- **Issue**: {code_fix_res['issue_summary']}\n"
            f"- **Why & Change**: {code_fix_res['explanation']}\n"
            f"- **Next Step**: Apply the diff below and click **Retest** in Assessment Center."
        )
    elif is_threat or not lower_q.strip():
        intent = "THREAT_ANALYSIS"
        chains = threat_overview["attack_chains"]
        top_threats = threat_overview["threats"][:3]
        lines = [
            f"### AI Threat Brief for `{project_key}` "
            f"(Risk Score: {threat_overview['risk_score']}/100 · {threat_overview['risk_level']})",
            str(threat_overview["executive_summary"]),
        ]
        if chains:
            lines.append("\n**Correlated Attack Chains:**")
            for ch in chains:
                lines.append(f"- `{ch['chain_id']}` ({ch['severity']}): {ch['title']}")
        if top_threats:
            lines.append("\n**Top Priority Findings:**")
            for th in top_threats:
                if th.get("finding_id") is not None:
                    referenced_ids.append(f"VULN#{th['finding_id']}")
                lines.append(
                    f"- **[{th['severity']}] {th['title']}** at `{th['where']}` — {th['why']}"
                )
        reply = "\n".join(lines)
    else:
        intent = "COPILOT_QA"
        if target_item:
            title = str(target_item.get("title") or "Workspace Finding")
            sev = str(target_item.get("severity") or "MEDIUM")
            remediation = str(
                target_item.get("remediation")
                or target_item.get("description")
                or "Review finding telemetry and run Retest."
            )
            if target_item.get("id") is not None:
                referenced_ids.append(f"{item_kind}#{target_item['id']}")
            reply = (
                f"### Copilot Guidance for `{project_key}`\n"
                f"Focusing on **[{sev}] {title}**:\n"
                f"- **Guidance**: {remediation}\n"
                f"- **Workspace State**: {threat_overview['open_vulnerabilities_count']} open "
                f"vulnerabilities, {threat_overview['open_qa_bugs_count']} open QA defects, "
                f"{len(runs)} assessment run(s).\n\n"
                "Ask me to **\"Fix the error line\"**, **\"Optimize this code\"**, or "
                "**\"Analyze security threats\"** for diffs and verification steps."
            )
        else:
            reply = (
                f"### SentinelX AI Copilot (`{project_key}`)\n"
                f"{threat_overview['executive_summary']}\n\n"
                "You can paste code to **fix vulnerabilities at the exact line** or "
                "**optimize code complexity**, or ask about OWASP Web/API/SAST findings."
            )

    llm_note = _optional_llm_enrichment(
        f"Project {project_key}. User question: {message[:400]}. "
        f"Grounded summary: {reply[:700]}. Concise 2-sentence verification tip only:"
    )
    mode = "BUILTIN_AI_ENGINE"
    if llm_note:
        mode = "HYBRID_LLM"
        reply = f"{reply}\n\n**LLM Tip:** {llm_note}"

    return {
        "project_key": project_key,
        "intent": intent,
        "mode": mode,
        "reply": reply,
        "referenced_ids": referenced_ids,
        "code_fix": code_fix_res,
        "optimization": optimization_res,
        "threat_overview": threat_overview if intent == "THREAT_ANALYSIS" else None,
        "suggested_prompts": [
            "Analyze all security threats in this project",
            "Fix the vulnerability at the exact error line",
            "Optimize my code for speed and complexity",
            "How do I verify the fix with Retest?",
        ],
        "safety_notice": "AI-GENERATED GUIDANCE · VERIFY CODE CHANGES BEFORE DEPLOYING",
    }
