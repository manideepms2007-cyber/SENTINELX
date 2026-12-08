"""AI Threat Intelligence & Attack-Chain Correlation Engine grounded in live SentinelX telemetry."""

from __future__ import annotations

from dataclasses import dataclass

_SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 14,
    "MEDIUM": 7,
    "LOW": 3,
    "INFO": 1,
}


@dataclass(frozen=True)
class AttackChainInsight:
    """Correlated multi-finding attack path derived from real project findings."""

    chain_id: str
    title: str
    severity: str
    summary: str
    mitigation_priority: str
    linked_items: list[str]

    def to_dict(self) -> dict[str, object]:
        return {
            "chain_id": self.chain_id,
            "title": self.title,
            "severity": self.severity,
            "summary": self.summary,
            "mitigation_priority": self.mitigation_priority,
            "linked_items": self.linked_items,
        }


def _safe_float(value: object, default: float = 0.0) -> float:
    try:
        return float(value) if value is not None else default
    except (TypeError, ValueError):
        return default


def _build_where_label(item: dict[str, object]) -> str:
    method = str(item.get("http_method") or item.get("httpMethod") or "GET")
    endpoint = item.get("endpoint_url") or item.get("endpointUrl")
    if endpoint:
        return f"{method} {endpoint}"
    file_path = item.get("file_path") or item.get("filePath")
    line_num = item.get("line_number") or item.get("lineNumber")
    if file_path:
        return f"{file_path}:{line_num or 1}"
    purl = item.get("package_purl") or item.get("packagePurl")
    if purl:
        return str(purl)
    return "Target workspace scope"


def _why_explainer(cwe_id: str, rule_id: str, owasp: str) -> str:
    combined = f"{cwe_id} {rule_id} {owasp}".upper()
    if "CWE-89" in combined or "SQL" in combined:
        return (
            "Untrusted input merged into SQL queries allows attackers to read, alter, or wipe "
            "application database tables."
        )
    if "CWE-78" in combined or "CWE-95" in combined or "EVAL" in combined or "EXEC" in combined:
        return (
            "Dynamic OS or code execution sinks allow arbitrary remote code execution (RCE) on "
            "the application host."
        )
    if "CWE-798" in combined or "GITLEAKS" in combined or "EXPOSED-DOTENV" in combined:
        return (
            "Exposed secrets or credentials enable attackers to authenticate directly to cloud "
            "APIs, databases, or CI systems without bypassing login forms."
        )
    if "CWE-639" in combined or "CWE-285" in combined or "BOLA" in combined or "BFLA" in combined:
        return (
            "Broken object/function authorization permits cross-tenant record harvesting or "
            "unauthorized administrative actions."
        )
    if "CWE-347" in combined or "JWT" in combined or "API2" in combined:
        return (
            "Weak or unverified JWT validation permits token forgery and arbitrary identity "
            "impersonation."
        )
    if "CWE-79" in combined or "XSS" in combined:
        return (
            "Unescaped reflection or unsafe DOM sinks enable script injection, session hijacking, "
            "and forged user actions inside browsers."
        )
    if "CWE-502" in combined or "TRIVY" in combined or "CVE-" in combined:
        return (
            "Vulnerable dependencies or unsafe deserializers expose known exploit gadgets in "
            "production request handlers."
        )
    return (
        "Security misconfiguration or weak control weakens defense-in-depth and widens the "
        "reachable attack surface."
    )


def _correlate_attack_chains(
    vulns: list[dict[str, object]],
    bugs: list[dict[str, object]],
) -> list[AttackChainInsight]:
    chains: list[AttackChainInsight] = []
    open_vulns = [
        v
        for v in vulns
        if str(v.get("status", "OPEN")).upper() not in {"RESOLVED", "FALSE_POSITIVE"}
    ]

    rules_map: list[tuple[str, str]] = []
    for v in open_vulns:
        tag = f"{v.get('rule_id') or v.get('ruleId') or ''} {v.get('title') or ''}".lower()
        ref = str(v.get("title") or v.get("rule_id") or v.get("ruleId") or "finding")
        rules_map.append((tag, ref))

    sec_kws = ("gitleaks", "dotenv", "secret", "key", "query")
    auth_kws = ("bfla", "bola", "jwt", "override", "csrf")
    inj_kws = ("sql", "exec", "eval", "pickle", "objectinputstream", "log4", "cve-2021-44228")
    web_kws = ("xss", "csp", "cors", "cookie", "tls", "verify=false")
    secrets = [ref for tag, ref in rules_map if any(k in tag for k in sec_kws)]
    auth_gaps = [ref for tag, ref in rules_map if any(k in tag for k in auth_kws)]
    rce_or_sqli = [ref for tag, ref in rules_map if any(k in tag for k in inj_kws)]
    web_hardening = [ref for tag, ref in rules_map if any(k in tag for k in web_kws)]

    if secrets and auth_gaps:
        chains.append(
            AttackChainInsight(
                chain_id="CHAIN-ATO-01",
                title="Credential Exposure + Authorization Gap = Privilege Takeover Path",
                severity="CRITICAL",
                summary=(
                    "Exposed secrets/tokens combined with broken endpoint/JWT authorization allow "
                    "rapid lateral escalation against admin or tenant endpoints."
                ),
                mitigation_priority="P0 — Rotate secrets and lock down auth checks immediately.",
                linked_items=(secrets[:2] + auth_gaps[:2]),
            )
        )
    if rce_or_sqli:
        chains.append(
            AttackChainInsight(
                chain_id="CHAIN-INJ-02",
                title="Direct Code / Data Injection Surface Detected",
                severity="CRITICAL",
                summary=(
                    "Injection or unsafe deserialization findings present direct compromise risk "
                    "if user-controlled inputs reach affected routes or parsers."
                ),
                mitigation_priority="P0 — Parameterize SQL and replace unsafe exec/deserializers.",
                linked_items=rce_or_sqli[:3],
            )
        )
    if web_hardening and bugs:
        bug_refs = [str(b.get("bug_key") or b.get("bugKey") or "QA bug") for b in bugs[:2]]
        chains.append(
            AttackChainInsight(
                chain_id="CHAIN-WEB-03",
                title="Browser Hardening Gaps Paired With Functional/UI QA Defects",
                severity="HIGH",
                summary=(
                    "Missing HTTP/cookie hardening headers alongside UI/API QA failures reduce "
                    "resilience against XSS, clickjacking, and broken regression flows."
                ),
                mitigation_priority="P1 — Apply CSP/HttpOnly headers and fix failing QA checks.",
                linked_items=(web_hardening[:2] + bug_refs),
            )
        )
    return chains


def analyze_threats(
    *,
    project_key: str,
    target_url: str | None = None,
    vulnerabilities: list[dict[str, object]] | None = None,
    bugs: list[dict[str, object]] | None = None,
    assessments: list[dict[str, object]] | None = None,
    code_snippet: str | None = None,
) -> dict[str, object]:
    """Generates a deterministic AI Threat Intelligence brief grounded in workspace records."""
    vulns = vulnerabilities or []
    qa_bugs = bugs or []
    runs = assessments or []

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    raw_score = 0

    for item in vulns:
        status = str(item.get("status", "OPEN")).upper()
        if status in {"RESOLVED", "FALSE_POSITIVE"}:
            continue
        sev = str(item.get("severity", "MEDIUM")).upper()
        if sev not in severity_counts:
            sev = "MEDIUM"
        severity_counts[sev] += 1
        raw_score += _SEVERITY_WEIGHTS.get(sev, 5)

    open_bugs = [
        b
        for b in qa_bugs
        if str(b.get("status", "OPEN")).upper() not in {"RESOLVED", "VERIFIED_FIXED"}
    ]
    for bug in open_bugs:
        sev = str(bug.get("severity", "MEDIUM")).upper()
        raw_score += max(2, _SEVERITY_WEIGHTS.get(sev, 5) // 2)

    if code_snippet and ("eval(" in code_snippet or "verify=False" in code_snippet):
        raw_score += 12

    risk_score = min(100, raw_score)
    risk_level = (
        "CRITICAL"
        if risk_score >= 70 or severity_counts["CRITICAL"] > 0
        else "HIGH"
        if risk_score >= 40 or severity_counts["HIGH"] > 0
        else "MEDIUM"
        if risk_score >= 15
        else "LOW"
    )

    sorted_vulns = sorted(
        vulns,
        key=lambda v: (
            str(v.get("status", "OPEN")).upper() in {"RESOLVED", "FALSE_POSITIVE"},
            not bool(v.get("in_cisa_kev") or v.get("inCisaKev")),
            -_safe_float(
                v.get("aspm_risk_score")
                if "aspm_risk_score" in v
                else v.get("aspmRiskScore"),
                _safe_float(
                    v.get("cvss_score") if "cvss_score" in v else v.get("cvssScore"), 5.0
                )
                * 10.0,
            ),
            -_safe_float(v.get("cvss_score") if "cvss_score" in v else v.get("cvssScore"), 5.0),
        ),
    )

    threat_briefs: list[dict[str, object]] = []
    for idx, v in enumerate(sorted_vulns[:8], start=1):
        sev = str(v.get("severity", "MEDIUM")).upper()
        cvss = _safe_float(v.get("cvss_score") if "cvss_score" in v else v.get("cvssScore"), 5.0)
        rule_id = str(v.get("rule_id") or v.get("ruleId") or "finding")
        cwe_id = str(v.get("cwe_id") or v.get("cweId") or "CWE-Unknown")
        owasp = str(v.get("owasp_category") or v.get("owaspCategory") or "OWASP Security")
        where = _build_where_label(v)
        title = str(v.get("title") or rule_id)
        remediation = str(v.get("remediation") or "Apply targeted patch and verify via Retest.")
        in_kev = bool(v.get("in_cisa_kev") or v.get("inCisaKev"))
        reachability = str(v.get("reachability_status") or v.get("reachabilityStatus") or "")
        evidence_level = (
            "CONFIRMED"
            if in_kev or reachability in {"RUNTIME_EXPOSED", "REACHABLE_IN_ENTRYPATH"}
            else "OBSERVED"
        )
        aspm_tier = v.get("aspm_priority_tier") or v.get("aspmPriorityTier")
        threat_briefs.append(
            {
                "threat_id": f"THR-{idx:02d}",
                "finding_id": v.get("id"),
                "title": title,
                "severity": sev,
                "cvss_score": cvss,
                "status": str(v.get("status", "OPEN")).upper(),
                "cwe_id": cwe_id,
                "owasp_category": owasp,
                "what": title,
                "where": where,
                "why": _why_explainer(cwe_id, rule_id, owasp),
                "impact": (
                    "High confidentiality/integrity impact across workspace assets."
                    if sev in {"CRITICAL", "HIGH"}
                    else "Moderate hardening gap that increases attack surface."
                ),
                "recommended_fix": remediation,
                "verification_step": (
                    f"Patch {where}, trigger a Retest / Run DAST on project {project_key}, and "
                    "confirm the finding clears with 0 regressions."
                ),
                "confidence": round(0.95 if sev in {"CRITICAL", "HIGH"} else 0.88, 2),
                "evidence_level": evidence_level,
                "in_cisa_kev": in_kev,
                "reachability_status": reachability or None,
                "aspm_priority_tier": str(aspm_tier) if aspm_tier else None,
            }
        )

    chains = _correlate_attack_chains(vulns, open_bugs)
    if not vulns and not open_bugs:
        executive_summary = (
            f"Project {project_key} currently has 0 persisted security vulnerabilities or open QA "
            f"defects across {len(runs)} recorded assessment run(s). Onboard and verify a target, "
            "then launch FULL / BLACK_BOX / WHITE_BOX scans to generate live AI threat briefs."
        )
    else:
        executive_summary = (
            f"Project {project_key} holds {severity_counts['CRITICAL']} Critical, "
            f"{severity_counts['HIGH']} High, {severity_counts['MEDIUM']} Medium open findings "
            f"and {len(open_bugs)} QA defect(s) (AI Risk {risk_score}/100 · {risk_level}). "
            f"Prioritize {len(chains)} correlated attack chain(s) before production promotion."
        )

    return {
        "project_key": project_key,
        "target_url": target_url,
        "engine": "BUILTIN_AI_THREAT_ENGINE",
        "risk_score": risk_score,
        "risk_level": risk_level,
        "open_vulnerabilities_count": sum(severity_counts.values()),
        "open_qa_bugs_count": len(open_bugs),
        "severity_breakdown": severity_counts,
        "executive_summary": executive_summary,
        "attack_chains": [c.to_dict() for c in chains],
        "threats": threat_briefs,
        "safety_notice": "AI-GENERATED THREAT BRIEF · GROUNDED IN PERSISTED SENTINELX TELEMETRY",
    }
