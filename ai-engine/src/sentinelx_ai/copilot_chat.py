"""Context-aware AI Security & QA Copilot Chatbot + optional live LLM synthesis."""

from __future__ import annotations

from sentinelx_ai.agent_router import AgentRouterResult, invoke_free_first_agent
from sentinelx_ai.code_fixer import generate_code_fix
from sentinelx_ai.code_optimizer import optimize_code
from sentinelx_ai.rca_analyzer import analyze_root_causes
from sentinelx_ai.test_generator import generate_test_cases
from sentinelx_ai.threat_intel import analyze_threats


def _optional_llm_enrichment(
    prompt: str,
    *,
    preferred_provider: str = "auto",
    free_only: bool = True,
) -> AgentRouterResult:
    """Optionally enriches explanation via configured free-first multi-agent cascade."""
    return invoke_free_first_agent(
        prompt,
        preferred_provider=preferred_provider,
        free_only=free_only,
        timeout_s=8.0,
    )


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
    executions: list[dict[str, object]] | None = None,
    logs: list[str] | None = None,
    discovered_endpoints: list[str] | None = None,
    preferred_provider: str = "auto",
    free_only: bool = True,
) -> dict[str, object]:
    """Answers security, QA, code-fix, RCA, test-gen, and optimization queries."""
    vulns = vulnerabilities or []
    qa_bugs = bugs or []
    runs = assessments or []
    execs = executions or []
    log_lines = logs or []
    turns = history or []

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

    is_rca = any(
        k in lower_q
        for k in ("root cause", "root-cause", "rca", "why did", "correlat", "flaky", "triage")
    )
    is_testgen = any(
        k in lower_q
        for k in (
            "generate test",
            "create test",
            "write test",
            "playwright test",
            "regression test",
            "test spec",
        )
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
    rca_res: dict[str, object] | None = None
    test_gen_res: dict[str, object] | None = None
    referenced_ids: list[str] = []

    if is_rca:
        rca_res = analyze_root_causes(
            project_key=project_key,
            target_url=target_url,
            vulnerabilities=vulns,
            bugs=qa_bugs,
            executions=execs,
            logs=log_lines,
        )
        intent = "ROOT_CAUSE_ANALYSIS"
        lines = [
            f"### Evidence-Grounded Root-Cause Analysis (`{project_key}`)",
            f"- **Primary Category**: `{rca_res['primary_category']}` "
            f"(Faithfulness Score: `{rca_res['faithfulness_score']}`)",
            f"- **Overview**: {rca_res['executive_summary']}",
        ]
        for hyp in rca_res["hypotheses"][:3]:
            for ref in hyp.get("evidence_refs", []):
                referenced_ids.append(str(ref["ref_id"]))
            lines.append(
                f"- **[{hyp['evidence_level']}] {hyp['title']}** — {hyp['root_cause_summary']}"
            )
        reply = "\n".join(lines)
    elif is_testgen:
        test_gen_res = generate_test_cases(
            project_key=project_key,
            target_url=target_url,
            vulnerabilities=vulns,
            bugs=qa_bugs,
            discovered_endpoints=discovered_endpoints,
            candidate_prompts=[message],
        )
        intent = "TEST_GENERATION"
        lines = [
            f"### AI Test Case Generator (`{project_key}`)",
            f"- **Generated Specs**: {test_gen_res['generated_count']} pending human review "
            f"(dedup skipped: {test_gen_res['skipped_duplicate_count']}, "
            f"destructive blocked: {test_gen_res['skipped_destructive_count']})",
        ]
        for tc in test_gen_res["test_cases"][:4]:
            referenced_ids.extend(str(c) for c in tc.get("cited_refs", []))
            lines.append(
                f"- `{tc['spec_key']}` **[{tc['suite_type']} · {tc['framework']}]** "
                f"{tc['title']} (`{tc['review_status']}`)"
            )
        reply = "\n".join(lines)
    elif is_optimize and (code_snippet or (target_item and target_item.get("code_snippet"))):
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

    history_excerpt = " | ".join(
        f"{t.get('role', 'user')}: {str(t.get('content', ''))[:120]}"
        for t in turns[-4:]
        if isinstance(t, dict) and t.get("content")
    )
    prompt_parts = [f"Project {project_key}."]
    if history_excerpt:
        prompt_parts.append(f"Recent history: {history_excerpt}.")
    prompt_parts.append(f"User question: {message[:400]}.")
    prompt_parts.append(f"Deterministic workspace analysis: {reply[:700]}.")
    prompt_parts.append("Provide concise, evidence-grounded remediation guidance:")

    llm_result = _optional_llm_enrichment(
        " ".join(prompt_parts),
        preferred_provider=preferred_provider,
        free_only=free_only,
    )
    llm_evaluated = bool(llm_result.text)
    if llm_result.text:
        mode = f"LIVE_LLM:{llm_result.provider_id.upper()}"
        reply = (
            f"{reply}\n\n"
            f"**AI Agent Synthesis ({llm_result.provider_id}"
            f"{' · ' + llm_result.model if llm_result.model else ''}"
            f" · {llm_result.cost_tier}):** {llm_result.text}"
        )
    elif llm_result.attempted_providers:
        mode = "STATIC_ANALYZER_LLM_FAILED"
        failed_summary = "; ".join(
            f"{pid}: {err}" for pid, err in llm_result.attempted_errors.items()
        )
        reply = (
            f"{reply}\n\n"
            f"**Live LLM Status:** Unable to evaluate with external LLM provider(s) "
            f"({failed_summary or 'request failed'}). Showing deterministic local analysis only."
        )
    else:
        mode = "STATIC_ANALYZER_NO_LLM"
        reply = (
            f"{reply}\n\n"
            "**Live LLM Status:** No live LLM provider configured for the selected policy. "
            "Showing deterministic workspace analysis only."
        )

    return {
        "project_key": project_key,
        "intent": intent,
        "mode": mode,
        "llm_evaluated": llm_evaluated,
        "provider_status": llm_result.provider_status,
        "provider_errors": dict(llm_result.attempted_errors),
        "reply": reply,
        "referenced_ids": list(dict.fromkeys(referenced_ids)),
        "code_fix": code_fix_res,
        "optimization": optimization_res,
        "threat_overview": threat_overview if intent == "THREAT_ANALYSIS" else None,
        "root_cause_report": rca_res,
        "generated_tests": test_gen_res,
        "agent_provider": llm_result.provider_id,
        "agent_model": llm_result.model,
        "agent_cost_tier": llm_result.cost_tier,
        "attempted_providers": list(llm_result.attempted_providers),
        "suggested_prompts": [
            "Analyze root causes across failed checks and vulnerabilities",
            "Generate human-reviewed regression tests for this project",
            "Analyze all security threats in this project",
            "Fix the vulnerability at the exact error line",
            "Optimize my code for speed and complexity",
        ],
        "safety_notice": "STATIC & AI ANALYSIS · VERIFY CODE CHANGES BEFORE DEPLOYING",
    }
