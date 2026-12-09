"""Multi-Signal Evidence-Grounded Root-Cause Analyzer correlating QA, Logs, Traces & Security."""

from __future__ import annotations

import re

from sentinelx_ai.contracts import (
    EvidenceReference,
    RootCauseAnalysisReport,
    RootCauseHypothesis,
)

_SECRET_MASK_RE = re.compile(
    r"(Bearer\s+[A-Za-z0-9._\-+/=]{8,}|sx_live_[A-Za-z0-9_\-]{6,})",
    re.IGNORECASE,
)


def _safe_snippet(text: object, max_len: int = 220) -> str:
    raw = str(text or "").strip().replace("\r", " ").replace("\n", " ")
    masked = _SECRET_MASK_RE.sub("[REDACTED]", raw)
    return masked[:max_len] + ("..." if len(masked) > max_len else "")


def analyze_root_causes(
    *,
    project_key: str,
    target_url: str | None = None,
    vulnerabilities: list[dict[str, object]] | None = None,
    bugs: list[dict[str, object]] | None = None,
    executions: list[dict[str, object]] | None = None,
    logs: list[str] | None = None,
) -> dict[str, object]:
    """Correlates QA executions, bugs, server logs, and vulnerabilities into cited RCA."""
    vulns = [
        v
        for v in (vulnerabilities or [])
        if str(v.get("status", "OPEN")).upper() not in {"RESOLVED", "FALSE_POSITIVE"}
    ]
    qa_bugs = [
        b
        for b in (bugs or [])
        if str(b.get("status", "OPEN")).upper() not in {"RESOLVED", "VERIFIED_FIXED"}
    ]
    execs = executions or []
    log_lines = [str(line) for line in (logs or []) if line and str(line).strip()]

    hypotheses: list[RootCauseHypothesis] = []
    correlated_signals: list[str] = []
    idx = 1

    # 1. Inspect failed QA executions (triage buckets, self-healing events, traces, DOM digests)
    failed_execs = [
        e for e in execs if str(e.get("status", "")).upper() in {"FAILED", "ERROR"}
    ]
    locator_healed_execs = [
        e
        for e in execs
        if int(e.get("healed_locator_count") or e.get("healedLocatorCount") or 0) > 0
    ]

    if locator_healed_execs or any(
        str(e.get("failure_category") or e.get("failureCategory") or "").upper() == "LOCATOR_DRIFT"
        for e in failed_execs
    ):
        refs: list[EvidenceReference] = []
        for ex in (locator_healed_execs + failed_execs)[:3]:
            case_key = str(ex.get("case_key") or ex.get("caseKey") or "QA-UI-01")
            msg = (
                ex.get("healing_summary")
                or ex.get("healingSummary")
                or ex.get("failure_reason")
                or ex.get("failureReason")
                or "UI selector drift detected"
            )
            refs.append(
                EvidenceReference(
                    source_type="EXECUTION",
                    ref_id=case_key,
                    snippet=_safe_snippet(msg),
                )
            )
        is_confirmed_drift = any(
            str(e.get("failure_category") or e.get("failureCategory") or "").upper()
            == "LOCATOR_DRIFT"
            for e in failed_execs
        )
        hypotheses.append(
            RootCauseHypothesis(
                hypothesis_id=f"RCA-{idx:02d}",
                category="LOCATOR_DRIFT",
                title="UI selector / markup refactor drifted brittle CSS locators",
                evidence_level="CONFIRMED" if is_confirmed_drift else "OBSERVED",
                confidence=0.93 if is_confirmed_drift else 0.89,
                root_cause_summary=(
                    "UI DOM elements shifted selector attributes; self-healing recorded fallback "
                    "matches or missing legacy CSS selectors without hiding business assertions."
                ),
                causal_chain=[
                    "Frontend markup changed legacy id/class selector",
                    "Primary locator lookup missed element -> heuristic ARIA/testid checked",
                ],
                evidence_refs=refs,
                recommended_action=(
                    "Promote semantic data-testid or ARIA role locators in Playwright journeys."
                ),
                verification_step="Re-run UI_TESTING journey and verify healedLocatorCount == 0.",
            )
        )
        correlated_signals.append("QA_UI_LOCATOR_DRIFT")
        idx += 1

    # 2. Correlate HTTP 401/403/500 logs + API/BFLA/Auth failures -> AUTH_MISCONFIG or APP_BUG
    auth_errors = [
        ln
        for ln in log_lines
        if any(k in ln.lower() for k in ("401", "403", "unauthorized", "jwt"))
    ]
    server_errors = [
        ln
        for ln in log_lines
        if any(
            k in ln.lower()
            for k in ("500", "502", "nullpointer", "traceback", "sqlsyntax", "exception")
        )
    ]
    auth_vulns = [
        v
        for v in vulns
        if any(
            k in f"{v.get('rule_id') or v.get('ruleId') or ''} {v.get('title') or ''}".lower()
            for k in ("bfla", "bola", "jwt", "auth", "401", "override", "csrf")
        )
    ]
    if auth_vulns or auth_errors:
        refs = []
        for av in auth_vulns[:2]:
            refs.append(
                EvidenceReference(
                    source_type="VULNERABILITY",
                    ref_id=f"VULN#{av.get('id') or av.get('rule_id') or av.get('ruleId')}",
                    snippet=_safe_snippet(av.get("title") or av.get("rule_id")),
                    endpoint_url=_str_or_none(av.get("endpoint_url") or av.get("endpointUrl")),
                    file_path=_str_or_none(av.get("file_path") or av.get("filePath")),
                )
            )
        for i_log, lg in enumerate(auth_errors[:2], start=1):
            refs.append(
                EvidenceReference(
                    source_type="LOG",
                    ref_id=f"LOG-AUTH-{i_log}",
                    snippet=_safe_snippet(lg),
                )
            )
        hypotheses.append(
            RootCauseHypothesis(
                hypothesis_id=f"RCA-{idx:02d}",
                category="AUTH_MISCONFIG",
                title="Authorization / JWT enforcement mismatch across API routes",
                evidence_level="INFERRED" if (auth_vulns and auth_errors) else "CONFIRMED",
                confidence=0.92 if (auth_vulns and auth_errors) else 0.85,
                root_cause_summary=(
                    "Observed authorization bypass findings or HTTP 401/403 boundary anomalies "
                    "between route guards and security probes."
                ),
                causal_chain=[
                    "API security or server telemetry flagged unguarded/mismatched role access",
                    "Cross-tenant IDOR, header override, or JWT algorithm enforcement gap",
                ],
                evidence_refs=refs,
                recommended_action=(
                    "Enforce RBAC + strict JWT signature checks before controller dispatch."
                ),
                verification_step=(
                    "Execute API_SECURITY + Retest to verify strict 401/403 enforcement."
                ),
            )
        )
        correlated_signals.append("AUTH_AND_API_BOUNDARY")
        idx += 1

    # 3. Correlate Failed QA bugs + 5xx server traces + SAST code flaws -> APP_BUG
    if failed_execs or qa_bugs or server_errors:
        refs = []
        for fe in failed_execs[:2]:
            case_key = str(fe.get("case_key") or fe.get("caseKey") or "QA-CHECK")
            refs.append(
                EvidenceReference(
                    source_type="EXECUTION",
                    ref_id=case_key,
                    snippet=_safe_snippet(
                        fe.get("failure_reason") or fe.get("failureReason") or "Execution failed"
                    ),
                )
            )
        for bg in qa_bugs[:2]:
            bug_key = str(bg.get("bug_key") or bg.get("bugKey") or f"BUG#{bg.get('id')}")
            refs.append(
                EvidenceReference(
                    source_type="QA_BUG",
                    ref_id=bug_key,
                    snippet=_safe_snippet(bg.get("title") or bg.get("description") or "QA Bug"),
                )
            )
        for i_s, sl in enumerate(server_errors[:2], start=1):
            refs.append(
                EvidenceReference(
                    source_type="LOG",
                    ref_id=f"LOG-5XX-{i_s}",
                    snippet=_safe_snippet(sl),
                )
            )
        for sv in [
            v for v in vulns if v not in auth_vulns and (v.get("file_path") or v.get("filePath"))
        ][:2]:
            refs.append(
                EvidenceReference(
                    source_type="VULNERABILITY",
                    ref_id=f"VULN#{sv.get('id') or sv.get('rule_id') or sv.get('ruleId')}",
                    snippet=_safe_snippet(sv.get("title")),
                    file_path=_str_or_none(sv.get("file_path") or sv.get("filePath")),
                )
            )

        multi_signal = sum(bool(x) for x in (failed_execs, qa_bugs, server_errors)) >= 2
        hypotheses.append(
            RootCauseHypothesis(
                hypothesis_id=f"RCA-{idx:02d}",
                category="APP_BUG",
                title=(
                    "Application runtime/contract failure correlated across QA & server telemetry"
                ),
                evidence_level="INFERRED" if multi_signal else "OBSERVED",
                confidence=0.90 if multi_signal else 0.78,
                root_cause_summary=(
                    "Correlated QA probe failures, open bug reports, and/or HTTP 5xx traces point "
                    "to an unhandled application error path rather than transient test infra noise."
                ),
                causal_chain=[
                    "Probe or boundary payload hit unhandled application branch",
                    "Server returned non-2xx error or violated contract schema assertion",
                ],
                evidence_refs=refs,
                recommended_action=(
                    "Inspect cited failing QA check and stack frame, add schema validation, and "
                    "patch handler exception path."
                ),
                verification_step="Re-run REGRESSION_TESTING and confirm QA-REG-01 passes cleanly.",
            )
        )
        correlated_signals.append("QA_APP_DEFECT_CHAIN")
        idx += 1

    # 4. Dependency KEV / Reachable SCA chain
    reachable_or_kev = [
        v
        for v in vulns
        if str(v.get("scan_type") or v.get("scanType") or "").upper() == "SCA"
        or bool(v.get("in_cisa_kev") or v.get("inCisaKev"))
    ]
    if reachable_or_kev:
        refs = [
            EvidenceReference(
                source_type="VULNERABILITY",
                ref_id=f"VULN#{v.get('id') or v.get('rule_id') or v.get('ruleId')}",
                snippet=_safe_snippet(
                    f"{v.get('rule_id') or v.get('ruleId')}: {v.get('title')}"
                ),
                file_path=_str_or_none(v.get("file_path") or v.get("filePath")),
            )
            for v in reachable_or_kev[:3]
        ]
        hypotheses.append(
            RootCauseHypothesis(
                hypothesis_id=f"RCA-{idx:02d}",
                category="DEP_VULN",
                title="Exploitable third-party package exposure in dependency tree",
                evidence_level="CONFIRMED",
                confidence=0.94,
                root_cause_summary=(
                    "Dependency scanner identified vulnerable or CISA KEV-listed packages used "
                    "in repository manifests."
                ),
                causal_chain=[
                    "Manifest/lockfile resolves vulnerable package version",
                    "Exploitability score amplified by reachability or KEV catalog presence",
                ],
                evidence_refs=refs,
                recommended_action="Upgrade flagged packages to fixed advisory versions.",
                verification_step="Re-run WHITE_BOX TRIVY scan and verify CVE closure.",
            )
        )
        correlated_signals.append("REACHABLE_SUPPLY_CHAIN")
        idx += 1

    # 5. Agentic / LLM AI security findings
    ai_vulns = [
        v
        for v in vulns
        if "AI_LLM"
        in str(v.get("scan_type") or v.get("scanType") or v.get("scanner") or "").upper()
        or "llm." in str(v.get("rule_id") or v.get("ruleId") or "").lower()
    ]
    if ai_vulns:
        refs = [
            EvidenceReference(
                source_type="VULNERABILITY",
                ref_id=f"VULN#{v.get('id') or v.get('rule_id') or v.get('ruleId')}",
                snippet=_safe_snippet(v.get("title")),
                endpoint_url=_str_or_none(v.get("endpoint_url") or v.get("endpointUrl")),
            )
            for v in ai_vulns[:3]
        ]
        hypotheses.append(
            RootCauseHypothesis(
                hypothesis_id=f"RCA-{idx:02d}",
                category="AGENTIC_AI_RISK",
                title="LLM / Agentic prompt boundary or tool-guard enforcement failure",
                evidence_level="CONFIRMED",
                confidence=0.95,
                root_cause_summary=(
                    "Active canary probes confirmed prompt override or dangerous tool parameter "
                    "acceptance on target AI endpoint."
                ),
                causal_chain=[
                    "Untrusted prompt content crossed instruction/data trust boundary",
                    "Missing tool parameter allowlist and system-prompt isolation",
                ],
                evidence_refs=refs,
                recommended_action=(
                    "Enforce structural delimiter isolation, schema-validated tool arguments, and "
                    "output secret scrubbing."
                ),
                verification_step="Run AI_LLM_SECURITY STANDARD profile to verify 0 canary echoes.",
            )
        )
        correlated_signals.append("AGENTIC_LLM_BOUNDARY")
        idx += 1

    # 6. Correlate OpenAPI contract drift / survived API mutations / Selenium driver errors
    contract_or_mutation_execs = [
        e
        for e in failed_execs
        if any(
            tag in str(e.get("case_key") or e.get("caseKey") or "").upper()
            for tag in ("QA-API-CONTRACT", "QA-API-MUTATION")
        )
    ]
    if contract_or_mutation_execs:
        refs = [
            EvidenceReference(
                source_type="EXECUTION",
                ref_id=str(ex.get("case_key") or ex.get("caseKey") or "QA-API-CONTRACT-01"),
                snippet=_safe_snippet(
                    ex.get("failure_reason")
                    or ex.get("failureReason")
                    or "Schema or mutation drift"
                ),
            )
            for ex in contract_or_mutation_execs[:3]
        ]
        hypotheses.append(
            RootCauseHypothesis(
                hypothesis_id=f"RCA-{idx:02d}",
                category="APP_BUG",
                title="OpenAPI schema drift or insufficient request payload validation",
                evidence_level="CONFIRMED",
                confidence=0.94,
                root_cause_summary=(
                    "Contract validation or safe API mutation probes showed schema violations "
                    "or accepted malformed/boundary-violating payloads."
                ),
                causal_chain=[
                    "API controller accepted malformed types/extra properties or drifted response",
                    "Missing DTO validation constraints or OpenAPI response alignment",
                ],
                evidence_refs=refs,
                recommended_action=(
                    "Enforce strict DTO/JSON Schema guards and align OpenAPI responses."
                ),
                verification_step=(
                    "Re-run API_TESTING with OpenAPI mutations enabled until 0 survive."
                ),
            )
        )
        correlated_signals.append("OPENAPI_CONTRACT_DRIFT")

    observed_count = sum(1 for h in hypotheses if h.evidence_level in {"OBSERVED", "CONFIRMED"})
    inferred_count = sum(1 for h in hypotheses if h.evidence_level == "INFERRED")
    hyp_count = sum(1 for h in hypotheses if h.evidence_level == "HYPOTHESIS")

    total_refs = sum(len(h.evidence_refs) for h in hypotheses)
    non_empty_refs = sum(1 for h in hypotheses for r in h.evidence_refs if r.ref_id and r.snippet)
    faithfulness = (
        round(non_empty_refs / total_refs, 2) if total_refs > 0 else None
    )

    if not hypotheses:
        summary = (
            f"Project {project_key} shows 0 active defects, 0 failed QA probes, and 0 open "
            f"security vulnerabilities across {len(execs)} execution record(s)."
        )
        primary = "CLEAN"
    else:
        top = hypotheses[0]
        primary = top.category
        summary = (
            f"Analyzed {len(execs)} QA execution(s), {len(qa_bugs)} open bug(s), {len(vulns)} "
            f"open security finding(s), and {len(log_lines)} log line(s) for {project_key}. "
            f"Primary Root Cause: [{top.evidence_level}] {top.title} "
            f"(Confidence {top.confidence:.0%})."
        )

    report = RootCauseAnalysisReport(
        project_key=project_key,
        primary_category=primary,
        faithfulness_score=faithfulness,
        observed_facts_count=observed_count,
        inferred_count=inferred_count,
        hypotheses_count=hyp_count,
        correlated_signals=correlated_signals,
        hypotheses=hypotheses,
        executive_summary=summary,
    )
    return report.model_dump()


def _str_or_none(value: object) -> str | None:
    if value is None:
        return None
    s = str(value).strip()
    return s if s else None
