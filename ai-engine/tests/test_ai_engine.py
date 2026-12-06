import pytest
from sentinelx_ai import (
    SeverityBand,
    analyze_threats,
    answer_copilot_chat,
    classify_cvss_band,
    generate_code_fix,
    optimize_code,
)


def test_cvss_severity_band_mapping() -> None:
    assert classify_cvss_band(9.8) == SeverityBand.CRITICAL
    assert classify_cvss_band(7.5) == SeverityBand.HIGH
    assert classify_cvss_band(5.0) == SeverityBand.MEDIUM
    assert classify_cvss_band(2.1) == SeverityBand.LOW
    assert classify_cvss_band(0.0) == SeverityBand.INFO


def test_cvss_rejects_out_of_range_scores() -> None:
    with pytest.raises(ValueError):
        classify_cvss_band(10.5)
    with pytest.raises(ValueError):
        classify_cvss_band(-0.1)


def test_ai_threat_analysis_correlates_findings_and_handles_empty_projects() -> None:
    empty = analyze_threats(project_key="CLEAN_APP")
    assert empty["risk_score"] == 0
    assert empty["threats"] == []

    threats = analyze_threats(
        project_key="VULN_APP",
        vulnerabilities=[
            {
                "id": 10,
                "rule_id": "gitleaks.aws-access-token",
                "title": "Exposed AWS Access Key ID",
                "severity": "CRITICAL",
                "cvss_score": 9.4,
                "cwe_id": "CWE-798",
                "file_path": "config.py",
                "line_number": 4,
            },
            {
                "id": 11,
                "rule_id": "api.bfla.admin-endpoint-unprotected",
                "title": "Administrative API endpoint accessible without authorization",
                "severity": "CRITICAL",
                "cvss_score": 8.5,
                "cwe_id": "CWE-285",
                "endpoint_url": "http://127.0.0.1:8081/api/admin/users",
                "http_method": "GET",
            },
        ],
        bugs=[{"id": 5, "bug_key": "BUG-1", "severity": "MEDIUM", "status": "OPEN"}],
    )
    assert threats["risk_score"] >= 50
    assert threats["risk_level"] == "CRITICAL"
    assert len(threats["attack_chains"]) >= 1
    assert threats["threats"][0]["where"] == "config.py:4"


def test_ai_code_fixer_patches_exact_error_line_and_adds_imports() -> None:
    src = "\n".join(
        [
            "def run(expr, cursor, name):",
            "    val = eval(expr)",
            '    cursor.execute(f"SELECT * FROM users WHERE name = \'{name}\'")',
            "    return val",
        ]
    )
    res = generate_code_fix(
        code=src,
        language="python",
        file_path="src/service.py",
        line_number=2,
        rule_id="python.lang.security.audit.eval-exec-detected",
    )
    assert res["language"] == "python"
    assert "import ast" in res["fixed_code"]
    assert "ast.literal_eval(expr)" in res["fixed_code"]
    assert "cursor.execute(\"SELECT * FROM users WHERE name = %s\", (name,))" in res["fixed_code"]
    assert "--- a/src/service.py" in res["unified_diff"]
    assert res["changed_lines"][0]["line_number"] == 2

    js_fix = generate_code_fix(
        code="const cfg = { rejectUnauthorized: false };",
        language="javascript",
    )
    assert "rejectUnauthorized: true" in js_fix["fixed_code"]


def test_ai_code_optimizer_rewrites_python_and_sql_bottlenecks() -> None:
    slow_py = "\n".join(
        [
            "import re",
            "def process(items):",
            "    out = ''",
            "    for item in items:",
            "        if re.search('abc', item):",
            "            out += item",
            "        if item in ['a', 'b']:",
            "            pass",
            "    return out",
        ]
    )
    opt = optimize_code(code=slow_py, language="python", file_path="worker.py")
    assert opt["optimizations_count"] >= 3
    assert "re.compile('abc')" in opt["optimized_code"]
    assert "_COMPILED_RE_1.search(item)" in opt["optimized_code"]
    assert "{'a', 'b'}" in opt["optimized_code"]
    assert "out_parts = []" in opt["optimized_code"]
    assert "out_parts.append(item)" in opt["optimized_code"]
    assert "--- a/worker.py" in opt["unified_diff"]

    range_len_py = "\n".join(
        [
            "import re",
            "def summarize(rows):",
            '    report = ""',
            "    for i in range(len(rows)):",
            '        if re.search("ERROR", rows[i]):',
            "            report += rows[i]",
            "    return report",
        ]
    )
    opt2 = optimize_code(code=range_len_py, language="python", file_path="logs.py")
    assert "for item in rows:" in opt2["optimized_code"]
    assert "_COMPILED_RE_1.search(item)" in opt2["optimized_code"]
    assert 'report = "".join(report_parts)' in opt2["optimized_code"]
    orig_ns: dict[str, object] = {}
    opt_ns: dict[str, object] = {}
    exec(range_len_py, orig_ns)  # noqa: S102 - testing verified AST optimizer output
    exec(opt2["optimized_code"], opt_ns)  # noqa: S102
    sample = ["INFO ok", "ERROR a", "WARN b", "ERROR c"]
    assert opt_ns["summarize"](sample) == orig_ns["summarize"](sample)

    sql_opt = optimize_code(
        code="SELECT * FROM vulnerabilities WHERE project_id = 1;",
        language="sql",
    )
    assert sql_opt["optimizations_count"] == 1
    assert "LIMIT 100" in sql_opt["optimized_code"]


def test_ai_copilot_chatbot_routes_fix_optimize_and_threat_intents() -> None:
    fix_reply = answer_copilot_chat(
        message="Please fix the eval error on line 2",
        project_key="APP1",
        code_snippet="x = 1\ny = eval(user_input)",
        line_number=2,
    )
    assert fix_reply["intent"] == "CODE_FIX"
    assert fix_reply["code_fix"] is not None
    assert "ast.literal_eval" in fix_reply["code_fix"]["fixed_code"]

    opt_reply = answer_copilot_chat(
        message="Optimize this SQL query performance",
        project_key="APP1",
        code_snippet="SELECT * FROM users;",
        language="sql",
    )
    assert opt_reply["intent"] == "CODE_OPTIMIZATION"
    assert opt_reply["optimization"] is not None
    assert "LIMIT 100" in opt_reply["optimization"]["optimized_code"]
