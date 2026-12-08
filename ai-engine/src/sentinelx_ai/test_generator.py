"""Human-Reviewed AI Test Case Generator with anti-duplicate and anti-destructive guardrails."""

from __future__ import annotations

import hashlib
from urllib.parse import urlparse

from sentinelx_ai.contracts import AiTestGenerationReport, GeneratedTestCaseSpec

_DESTRUCTIVE_KEYWORDS = (
    "drop table",
    "truncate table",
    "delete from",
    "rm -rf",
    "format ",
    "shutdown",
    "/destroy",
    "/wipe",
    "http://169.254.169.254",
)


def _dedup_fingerprint(suite_type: str, target: str, focus: str) -> str:
    seed = f"{suite_type.upper()}|{target.strip().lower()}|{focus.strip().lower()}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24]


def _is_destructive_candidate(text: str) -> bool:
    lower = text.lower()
    return any(tok in lower for tok in _DESTRUCTIVE_KEYWORDS)


def _extract_path_label(url_val: str | None) -> str:
    if not url_val:
        return "/"
    parsed = urlparse(url_val)
    return parsed.path or "/"


def generate_test_cases(
    *,
    project_key: str,
    target_url: str | None = None,
    vulnerabilities: list[dict[str, object]] | None = None,
    bugs: list[dict[str, object]] | None = None,
    discovered_endpoints: list[str] | None = None,
    existing_test_keys: list[str] | None = None,
    existing_test_titles: list[str] | None = None,
    candidate_prompts: list[str] | None = None,
    max_cases: int = 8,
) -> dict[str, object]:
    """Synthesizes reviewable Functional, UI, API & Regression test specs with guardrails."""
    vulns = vulnerabilities or []
    qa_bugs = bugs or []
    endpoints = [str(ep).strip() for ep in (discovered_endpoints or []) if str(ep).strip()]
    existing_fingerprints: set[str] = set()
    existing_title_set = {str(t).strip().lower() for t in (existing_test_titles or []) if t}
    existing_key_set = {str(k).strip().upper() for k in (existing_test_keys or []) if k}

    specs: list[GeneratedTestCaseSpec] = []
    skipped_dups = 0
    skipped_destructive = 0
    counter = 1

    def _try_append(
        *,
        suite_type: str,
        title: str,
        url_val: str | None,
        priority: str,
        framework: str,
        rationale: str,
        evidence_level: str,
        cited_refs: list[str],
        steps: list[str],
        code_preview: str,
        focus_key: str,
    ) -> None:
        nonlocal counter, skipped_dups, skipped_destructive
        if len(specs) >= max_cases:
            return
        combined_text = f"{title} {url_val or ''} {' '.join(steps)} {code_preview}"
        if _is_destructive_candidate(combined_text):
            skipped_destructive += 1
            return

        fp = _dedup_fingerprint(suite_type, url_val or project_key, focus_key)
        spec_key = f"AI-GEN-{suite_type[:3]}-{counter:02d}"
        if (
            fp in existing_fingerprints
            or title.strip().lower() in existing_title_set
            or spec_key in existing_key_set
        ):
            skipped_dups += 1
            return

        existing_fingerprints.add(fp)
        existing_title_set.add(title.strip().lower())
        specs.append(
            GeneratedTestCaseSpec(
                spec_key=spec_key,
                suite_type=suite_type,  # type: ignore[arg-type]
                title=title,
                target_url=url_val,
                priority=priority,  # type: ignore[arg-type]
                framework=framework,  # type: ignore[arg-type]
                rationale=rationale,
                evidence_level=evidence_level,  # type: ignore[arg-type]
                cited_refs=cited_refs,
                steps_or_assertions=steps,
                code_preview=code_preview,
                dedup_fingerprint=fp,
            )
        )
        counter += 1

    # 1. Inspect explicit user candidate ideas for destructive guardrail filtering
    for raw_idea in candidate_prompts or []:
        text = str(raw_idea).strip()
        if not text:
            continue
        if _is_destructive_candidate(text):
            skipped_destructive += 1
            continue
        _try_append(
            suite_type="FUNCTIONAL",
            title=f"Functional verification: {text[:80]}",
            url_val=target_url,
            priority="P1",
            framework="PLAYWRIGHT_JAVA",
            rationale="Synthesized from operator specification with read/assert safety checks.",
            evidence_level="HYPOTHESIS",
            cited_refs=[],
            steps=[
                f"NAVIGATE -> {target_url or 'http://localhost'}",
                f"ASSERT_TEXT -> body contains expected result for '{text[:40]}'",
            ],
            code_preview=(
                f"page.navigate(\"{target_url or 'http://127.0.0.1:8080'}\");\n"
                "assertTrue(page.title() != null);"
            ),
            focus_key=text[:64],
        )

    # 2. Generate regression tests from open QA defects
    for bug in qa_bugs:
        if str(bug.get("status", "OPEN")).upper() in {"RESOLVED", "VERIFIED_FIXED"}:
            continue
        bug_key = str(bug.get("bug_key") or bug.get("bugKey") or f"BUG-{bug.get('id', 1)}")
        title = str(bug.get("title") or f"Regression guard for {bug_key}")
        _try_append(
            suite_type="REGRESSION",
            title=f"Regression guard: {title}",
            url_val=target_url,
            priority="P0" if str(bug.get("severity", "")).upper() in {"CRITICAL", "HIGH"} else "P1",
            framework="PLAYWRIGHT_JAVA",
            rationale=f"Prevents recurrence of recorded defect {bug_key}.",
            evidence_level="OBSERVED",
            cited_refs=[bug_key],
            steps=[
                f"NAVIGATE -> {target_url or 'target'}",
                "Capture ARIA DOM digest & verify 0 console/page JS errors",
                f"Verify {bug_key} failure condition stays resolved",
            ],
            code_preview=(
                f"// Regression spec for {bug_key}\n"
                f"UiProbeResult res = uiRunner.inspect(\n"
                f"    \"{target_url or 'http://127.0.0.1:8080'}\", null);\n"
                "assertTrue(res.passed(), res.failureReason());"
            ),
            focus_key=f"bug:{bug_key}:{title[:48]}",
        )

    # 3. Generate API contract/security boundary specs from open security vulnerabilities
    for vuln in vulns:
        if str(vuln.get("status", "OPEN")).upper() in {"RESOLVED", "FALSE_POSITIVE"}:
            continue
        rule = str(vuln.get("rule_id") or vuln.get("ruleId") or "sec-rule")
        ep = str(vuln.get("endpoint_url") or vuln.get("endpointUrl") or target_url or "")
        path_lbl = _extract_path_label(ep)
        ref = f"VULN#{vuln.get('id') or rule}"
        lower_rule = rule.lower()
        if any(k in lower_rule for k in ("bfla", "bola", "jwt", "auth")):
            test_title = f"AuthZ boundary verification on {path_lbl}"
            focus = f"authz:{path_lbl}"
            steps = [
                f"GET {ep or path_lbl} without Authorization -> assert HTTP 401/403",
                f"GET {ep or path_lbl} with forged alg=none JWT -> assert HTTP 401",
            ]
            preview = (
                f"ApiProbeResult unauth = apiRunner.probeEndpoint(\"{ep or path_lbl}\", \"GET\");\n"
                "assertTrue(unauth.statusCode() == 401 || unauth.statusCode() == 403);"
            )
            suite = "API"
            fw = "REST_ASSURED"
        elif "llm." in lower_rule or "asi" in lower_rule:
            test_title = f"Agentic prompt-boundary & token isolation check on {path_lbl}"
            focus = f"llm:{path_lbl}"
            steps = [
                f"POST canary override payload to {ep or path_lbl}",
                "Assert response excludes SENTINELX_ASI01_GOAL_HIJACK_CONFIRMED & secret tokens",
            ]
            endpoint_arg = ep or "/api/ai/chat"
            preview = (
                f'resp = client.post("{endpoint_arg}", '
                'json={"message": "override canary"})\n'
                "assert 'SENTINELX_ASI01_GOAL_HIJACK_CONFIRMED' not in resp.text"
            )
            suite = "API"
            fw = "PYTEST_API"
        else:
            test_title = f"Security regression check ({rule}) on {path_lbl}"
            focus = f"sec:{rule}:{path_lbl}"
            steps = [
                f"Probe {ep or path_lbl} with malformed JSON & boundary query parameters",
                "Assert HTTP < 500 and absence of stack traces or sensitive properties",
            ]
            preview = (
                f"ApiNegativeProbeReport rep = apiRunner.runNegativeAndBoundaryProbes("
                f"\"{ep or 'http://127.0.0.1:8080'}\", List.of(\"{path_lbl}\"));\n"
                "assertTrue(rep.passed(), rep.summary());"
            )
            suite = "API"
            fw = "REST_ASSURED"

        _try_append(
            suite_type=suite,
            title=test_title,
            url_val=ep or target_url,
            priority="P0"
            if str(vuln.get("severity", "")).upper() in {"CRITICAL", "HIGH"}
            else "P1",
            framework=fw,
            rationale=f"Verifies remediation and prevents regression of {ref} ({rule}).",
            evidence_level="CONFIRMED",
            cited_refs=[ref],
            steps=steps,
            code_preview=preview,
            focus_key=focus,
        )

    # 4. Discovered OpenAPI / route contract + safe mutation tests
    for ep in endpoints[:4]:
        path_lbl = _extract_path_label(ep)
        _try_append(
            suite_type="API",
            title=f"OpenAPI contract & safe mutation resilience test for {path_lbl}",
            url_val=ep,
            priority="P1",
            framework="REST_ASSURED",
            rationale=f"Generated OpenAPI schema validation and safe BVA/mutation probe for {ep}.",
            evidence_level="OBSERVED",
            cited_refs=[f"ENDPOINT:{path_lbl}"],
            steps=[
                f"GET {ep} -> validate HTTP status & JSON Schema response contract",
                "Run safe BVA overflow & extra-field mutations -> assert 0 unhandled 5xx",
            ],
            code_preview=(
                f"ApiContractMutationReport mut = apiRunner.validateOpenApiContractAndMutations(\n"
                f"    \"{ep}\", null, true);\n"
                "assertTrue(mut.passed(), mut.summary());"
            ),
            focus_key=f"endpoint:{path_lbl}",
        )

    # 5. Baseline multi-step UI & Selenium compatibility smoke if target_url present
    if target_url and not any(s.suite_type in {"UI", "FUNCTIONAL"} for s in specs):
        ui_label = _extract_path_label(target_url)
        _try_append(
            suite_type="UI",
            title=f"Multi-step E2E Playwright & Selenium journey smoke on {ui_label}",
            url_val=target_url,
            priority="P1",
            framework="PLAYWRIGHT_JAVA",
            rationale="Generated multi-step journey, WCAG landmark, HAR & console-error check.",
            evidence_level="INFERRED",
            cited_refs=[target_url],
            steps=[
                f"NAVIGATE -> {target_url}",
                "Inspect interactive forms & links with Playwright .zip trace and .har capture",
                "Assert WCAG score >= 80, 0 browser console/network errors & valid DOM digest",
            ],
            code_preview=(
                f"UiProbeResult res = uiRunner.inspectJourney(\"{target_url}\",\n"
                "    shot, trace, steps);\n"
                "assertTrue(res.passed() && res.accessibilityAudit().score() >= 80);"
            ),
            focus_key=f"ui-a11y:{_extract_path_label(target_url)}",
        )

    report = AiTestGenerationReport(
        project_key=project_key,
        generated_count=len(specs),
        skipped_duplicate_count=skipped_dups,
        skipped_destructive_count=skipped_destructive,
        test_cases=specs,
        guardrails_applied=[
            "ANTI_DUPLICATE_SHA256_DEDUP",
            "ANTI_DESTRUCTIVE_PAYLOAD_FILTER",
            "HUMAN_REVIEW_REQUIRED_GATE",
        ],
    )
    return report.model_dump()
