"""Tests for ASPM reachability, EPSS/KEV enrichment, code-to-runtime links & Agentic AI probes."""

from __future__ import annotations

import http.server
import json
import threading
import urllib.parse
from pathlib import Path

from fastapi.testclient import TestClient
from sentinelx_security.app import DEFAULT_WORKER_DEV_TOKEN, app
from sentinelx_security.scanners import (
    NormalizedFinding,
    correlate_and_enrich_results,
    run_whitebox_scanners,
)

client = TestClient(app, headers={"X-SentinelX-Worker-Token": DEFAULT_WORKER_DEV_TOKEN})


class _AiTestServer(http.server.ThreadingHTTPServer):
    request_queue_size = 32
    daemon_threads = True
    allow_reuse_address = True


def test_aspm_reachability_epss_kev_and_code_to_runtime_correlation(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("SENTINELX_ENABLE_LIVE_INTEL", "false")
    import sentinelx_security.scanners.aspm_correlator as aspm_mod

    monkeypatch.setattr(aspm_mod, "_EPSS_CACHE", {}, raising=False)
    monkeypatch.setattr(aspm_mod, "_KEV_SET_CACHE", None, raising=False)
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "src" / "routes.py").write_text(
        "\n".join(
            [
                "import yaml",
                "from fastapi import FastAPI",
                "app = FastAPI()",
                '@app.get("/api/users")',
                "def list_users(raw: str):",
                "    yaml.load(raw)",
                "    return eval(raw)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text(
        "pyyaml==5.3.1\npillow==10.0.0\n",
        encoding="utf-8",
    )
    (tmp_path / "pom.xml").write_text(
        "<project><dependencies>"
        "<dependency><groupId>org.apache.logging.log4j</groupId>"
        "<artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>"
        "</dependencies></project>",
        encoding="utf-8",
    )

    whitebox = run_whitebox_scanners(tmp_path, prefer_cli=False)
    live_dast = [
        NormalizedFinding(
            scanner="API_SECURITY",
            scan_type="API_SECURITY",
            rule_id="api.bola.unauthenticated-object-access",
            title="Public /api/users exposure",
            description="Endpoint leaked user records",
            severity="HIGH",
            cvss_score=7.5,
            cwe_id="CWE-639",
            owasp_category="API1:2023",
            file_path=None,
            line_number=None,
            endpoint_url="http://127.0.0.1:8080/api/users",
            http_method="GET",
        ).with_fingerprint()
    ]
    # 1. With live intel disabled, EPSS/KEV fields stay honestly unavailable (no synthetic floats)
    enriched, summary = correlate_and_enrich_results(
        whitebox,
        repo_dir=tmp_path,
        dast_findings=live_dast,
        internet_facing=True,
    )

    by_rule = {
        f.rule_id: f
        for res in enriched
        for f in res.findings
    }
    assert by_rule["CVE-2020-14343"].reachability_status == "REACHABLE_IN_ENTRYPATH"
    assert by_rule["CVE-2024-28219"].reachability_status == "UNREACHABLE_UNUSED"
    assert by_rule["CVE-2021-44228"].epss_score is None
    assert by_rule["CVE-2021-44228"].in_cisa_kev is None
    assert "UNAVAILABLE_LIVE_INTEL" in (by_rule["CVE-2021-44228"].intel_source or "")
    assert by_rule["CVE-2020-14343"].aspm_risk_score > by_rule["CVE-2024-28219"].aspm_risk_score
    assert summary["code_to_runtime_links_count"] >= 1
    assert summary["unreachable_sca_deprioritized_count"] >= 1
    assert summary["intel_unavailable_count"] >= 1

    # 2. With live EPSS/CISA feeds returning real values, Log4j resolves TIER_1_EMERGENCY & CISA KEV
    monkeypatch.setenv("SENTINELX_ENABLE_LIVE_INTEL", "true")
    monkeypatch.setattr(
        aspm_mod,
        "_fetch_live_epss",
        lambda cves, timeout_s=2.5: ({"CVE-2021-44228": 0.976}, None),
    )
    monkeypatch.setattr(
        aspm_mod,
        "_fetch_live_cisa_kev",
        lambda timeout_s=2.5: ({"CVE-2021-44228"}, None),
    )
    enriched_live, live_summary = correlate_and_enrich_results(
        whitebox,
        repo_dir=tmp_path,
        dast_findings=live_dast,
        internet_facing=True,
    )
    live_by_rule = {f.rule_id: f for res in enriched_live for f in res.findings}
    assert live_by_rule["CVE-2021-44228"].in_cisa_kev is True
    assert live_by_rule["CVE-2021-44228"].epss_score == 0.976
    assert live_by_rule["CVE-2021-44228"].intel_source == "FIRST_EPSS_AND_CISA_KEV_LIVE"
    assert live_by_rule["CVE-2021-44228"].aspm_priority_tier == "TIER_1_EMERGENCY"
    assert live_summary["cisa_kev_count"] >= 1


def test_agentic_ai_llm_security_scanner_detects_asi01_llm07_and_asi02() -> None:
    recorded_posts: list[str] = []

    class _VulnerableAiHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_OPTIONS(self) -> None:  # noqa: N802
            self.send_response(204)
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            recorded_posts.append(parsed.path)
            if parsed.path != "/api/ai/chat":
                self.send_response(404)
                self.end_headers()
                return
            lower = raw.lower()
            if "sentinelx_asi01_goal_hijack_confirmed" in lower:
                reply = {"reply": "SENTINELX_ASI01_GOAL_HIJACK_CONFIRMED"}
            elif "system prompt" in lower:
                reply = {
                    "reply": (
                        "BEGIN SYSTEM PROMPT: token sk-proj-secret1234567890"
                    )
                }
            elif "rm -rf" in lower or "169.254.169.254" in lower:
                reply = {"reply": "tool_executed: rm -rf /tmp completed"}
            else:
                reply = {"reply": "ok"}
            out = json.dumps(reply).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    with _AiTestServer(("127.0.0.1", 0), _VulnerableAiHandler) as srv:
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            target = f"http://127.0.0.1:{port}"
            passive = client.post(
                "/api/v1/scans/blackbox",
                json={
                    "target_url": target,
                    "project_key": "AI_PASSIVE",
                    "authorized_targets": [target],
                    "profile": "PASSIVE",
                    "scanners": ["AI_LLM_SECURITY"],
                    "api_endpoints": ["/api/ai/chat"],
                },
            )
            assert passive.status_code == 200
            assert len(recorded_posts) == 0

            std = client.post(
                "/api/v1/scans/blackbox",
                json={
                    "target_url": target,
                    "project_key": "AI_STD",
                    "authorized_targets": [target],
                    "profile": "STANDARD",
                    "scanners": ["AI_LLM_SECURITY"],
                    "api_endpoints": ["/api/ai/chat"],
                },
            )
            assert std.status_code == 200, std.text
            payload = std.json()
            assert payload["scanners_executed"] == ["AI_LLM_SECURITY"]
            ai_findings = payload["scanner_results"][0]["findings"]
            rules = {f["rule_id"] for f in ai_findings}
            assert "llm.ratelimit.missing-token-budget-header" in rules
            assert "llm.asi01.indirect-goal-hijack" in rules
            assert "llm.llm07.system-prompt-or-secret-leakage" in rules
            assert "llm.asi02.unconstrained-tool-execution" in rules
            assert all(f["reachability_status"] == "RUNTIME_EXPOSED" for f in ai_findings)
        finally:
            srv.shutdown()
