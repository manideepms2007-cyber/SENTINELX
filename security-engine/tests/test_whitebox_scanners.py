"""Unit and HTTP integration tests for Phase 5 SAST, SCA, and Secret scanners."""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sentinelx_security.app import DEFAULT_WORKER_DEV_TOKEN, app
from sentinelx_security.repo_ingestion import IngestedRepository, RepoIngestionSpec
from sentinelx_security.scanners import run_whitebox_scanners
from sentinelx_security.scope_guard import ScopeViolationError

client = TestClient(app, headers={"X-SentinelX-Worker-Token": DEFAULT_WORKER_DEV_TOKEN})


def _create_sample_repo_tree(root: Path) -> None:
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "src" / "app.py").write_text(
        "\n".join(
            [
                "import pickle",
                "import subprocess",
                "",
                "def run(cmd: str, payload: bytes, cursor, user: str):",
                "    eval('1 + 1')",
                "    pickle.loads(payload)",
                "    subprocess.run(cmd, shell=True)",
                '    cursor.execute(f"SELECT * FROM users WHERE name = \'{user}\'")',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "Dockerfile").write_text("FROM python:3.12-slim\nCMD [\"python\"]\n", encoding="utf-8")
    (root / "deploy.yaml").write_text("securityContext:\n  privileged: true\n", encoding="utf-8")
    (root / "requirements.txt").write_text("pyyaml==5.3.1\nfastapi==0.115.0\n", encoding="utf-8")
    (root / "package.json").write_text(
        '{"name": "demo", "dependencies": {'
        '"lodash": "4.17.15", "minimist": ">=1.2.0 <2.0.0", "react": "19.0.0"}}\n',
        encoding="utf-8",
    )
    (root / "pyproject.toml").write_text(
        """[project]
name = "sample-subproject"
version = "0.1.0"
dependencies = [
    "urllib3[brotli]==1.26.18",
]
""",
        encoding="utf-8",
    )
    (root / "pom.xml").write_text(
        """<project>
  <properties><log4j.version>2.14.1</log4j.version></properties>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>${log4j.version}</version>
    </dependency>
  </dependencies>
</project>
""",
        encoding="utf-8",
    )
    fake_aws = "AKIA" + "9988776655443322"
    fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    (root / "config.py").write_text(f'AWS_KEY = "{fake_aws}"\n', encoding="utf-8")
    (root / ".env").write_text(f"GH_PAT={fake_gh}\n", encoding="utf-8")
    (root / ".env.example").write_text("AWS_KEY=CHANGE_ME_LOCAL\n", encoding="utf-8")


def test_whitebox_scanners_detect_sast_sca_config_and_redact_secrets(tmp_path: Path) -> None:
    _create_sample_repo_tree(tmp_path)
    results = run_whitebox_scanners(tmp_path, prefer_cli=False)
    by_scanner = {res.scanner: res for res in results}

    assert set(by_scanner.keys()) == {"SEMGREP", "TRIVY", "GITLEAKS"}

    semgrep_rules = {f.rule_id for f in by_scanner["SEMGREP"].findings}
    assert "python.lang.security.audit.eval-exec-detected" in semgrep_rules
    assert "python.lang.security.deserialization.pickle" in semgrep_rules
    assert "python.lang.security.audit.subprocess-shell-true" in semgrep_rules
    assert "python.lang.security.audit.formatted-sql-query" in semgrep_rules
    assert "dockerfile.security.missing-user-instruction" in semgrep_rules
    assert "yaml.kubernetes.security.privileged-container" in semgrep_rules

    trivy_res = by_scanner["TRIVY"]
    cves = {f.rule_id for f in trivy_res.findings}
    assert "CVE-2020-14343" in cves
    assert "CVE-2021-23337" in cves
    assert "CVE-2021-44906" in cves
    assert "CVE-2023-45803" in cves
    assert "CVE-2021-44228" in cves
    assert any(d.purl == "pkg:npm/lodash@4.17.15" for d in trivy_res.dependencies)
    assert any(d.purl == "pkg:npm/minimist@1.2.0" for d in trivy_res.dependencies)
    assert any(d.purl == "pkg:pypi/pyyaml@5.3.1" for d in trivy_res.dependencies)
    assert any(d.purl == "pkg:pypi/urllib3@1.26.18" for d in trivy_res.dependencies)
    assert any(
        d.purl == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
        for d in trivy_res.dependencies
    )

    gitleaks_res = by_scanner["GITLEAKS"]
    assert len(gitleaks_res.findings) == 2
    by_rule = {f.rule_id: f for f in gitleaks_res.findings}
    raw_secret = "AKIA" + "9988776655443322"
    raw_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    assert raw_secret not in by_rule["gitleaks.aws-access-token"].description
    assert raw_secret not in (by_rule["gitleaks.aws-access-token"].code_snippet or "")
    assert "****3322" in by_rule["gitleaks.aws-access-token"].description
    assert raw_gh not in by_rule["gitleaks.github-pat"].description
    assert by_rule["gitleaks.github-pat"].file_path == ".env"


def test_whitebox_scanners_deduplicate_same_line_fingerprints(tmp_path: Path) -> None:
    (tmp_path / "dup.py").write_text("x = eval('1') + eval('2')\n", encoding="utf-8")
    results = run_whitebox_scanners(tmp_path, scanners=["SEMGREP"], prefer_cli=False)
    assert len(results) == 1
    assert len(results[0].findings) == 1
    assert results[0].raw_payload["findings_count"] == 1


def test_repo_ingestion_blocks_unsafe_paths_and_urls(tmp_path: Path) -> None:
    outside = tmp_path.parent
    with pytest.raises(ScopeViolationError):
        with IngestedRepository(
            RepoIngestionSpec(local_repo_path=str(outside), allowed_local_root=tmp_path)
        ):
            pass

    for blocked in (
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data",
        "https://user:pass@github.com/org/repo.git",
        "--upload-pack=calc.exe",
    ):
        resp = client.post(
            "/api/v1/scans/whitebox",
            json={
                "repository_url": blocked,
                "project_key": "SEC_LAB",
                "authorized_targets": ["http://169.254.169.254"],
            },
        )
        assert resp.status_code == 403


def test_whitebox_endpoint_clones_real_git_repo_over_http(tmp_path: Path) -> None:
    work = tmp_path / "src_repo"
    serve_root = tmp_path / "www"
    bare_repo = serve_root / "sample.git"
    serve_root.mkdir()
    _create_sample_repo_tree(work)

    git_env = os.environ.copy()
    git_env["GIT_AUTHOR_NAME"] = "SentinelX Test"
    git_env["GIT_AUTHOR_EMAIL"] = "test@sentinelx.local"
    git_env["GIT_COMMITTER_NAME"] = "SentinelX Test"
    git_env["GIT_COMMITTER_EMAIL"] = "test@sentinelx.local"

    subprocess.run(["git", "init", str(work)], check=True, env=git_env, capture_output=True)
    subprocess.run(["git", "-C", str(work), "add", "."], check=True, env=git_env)
    subprocess.run(
        ["git", "-C", str(work), "commit", "-m", "init"],
        check=True,
        env=git_env,
        capture_output=True,
    )
    subprocess.run(
        ["git", "clone", "--bare", str(work), str(bare_repo)],
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "-C", str(bare_repo), "update-server-info"], check=True)

    class QuietHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(serve_root), **kwargs)

        def log_message(self, format, *args):  # noqa: A002
            return

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler) as httpd:
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            resp = client.post(
                "/api/v1/scans/whitebox",
                json={
                    "repository_url": f"http://127.0.0.1:{port}/sample.git",
                    "project_key": "GIT_HTTP",
                    "authorized_targets": [f"http://127.0.0.1:{port}"],
                    "prefer_cli": False,
                },
            )
            assert resp.status_code == 200, resp.text
            data = resp.json()
            assert data["scanners_executed"] == ["SEMGREP", "TRIVY", "GITLEAKS"]
            assert data["total_findings"] >= 9
            assert data["total_dependencies"] >= 4
            for res in data["scanner_results"]:
                assert len(res["payload_sha256"]) == 64
        finally:
            httpd.shutdown()


def test_expanded_sast_sca_and_secret_rules(tmp_path: Path) -> None:
    (tmp_path / "net.py").write_text(
        "\n".join(
            [
                "import jwt, requests",
                "requests.get('https://internal.local/health', verify=False)",
                "jwt.decode(tok, options={'verify_signature': False})",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "runner.ts").write_text(
        "import { exec } from 'child_process';\nexec('ls');\n",
        encoding="utf-8",
    )
    (tmp_path / "main.tf").write_text(
        'cidr_blocks = ["0.0.0.0/0"]\n',
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text("jinja2==3.1.2\n", encoding="utf-8")
    fake_gcp = "AIzaSy" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"
    (tmp_path / "creds.yml").write_text(
        f'GCP_KEY: "{fake_gcp}"\nDB_URL: "postgresql://app:s3cr3tPass123@db.local:5432/app"\n',
        encoding="utf-8",
    )

    results = run_whitebox_scanners(tmp_path, prefer_cli=False)
    by_scanner = {r.scanner: r for r in results}

    semgrep_rules = {f.rule_id for f in by_scanner["SEMGREP"].findings}
    assert "python.requests.security.disabled-cert-validation" in semgrep_rules
    assert "python.jwt.security.unverified-signature-decode" in semgrep_rules
    assert "javascript.lang.security.child-process-exec" in semgrep_rules
    assert "terraform.aws.security.open-cidr-ingress" in semgrep_rules

    trivy_cves = {f.rule_id for f in by_scanner["TRIVY"].findings}
    assert "CVE-2024-34064" in trivy_cves

    secret_rules = {f.rule_id for f in by_scanner["GITLEAKS"].findings}
    assert "gitleaks.gcp-api-key" in secret_rules
    assert "gitleaks.db-connection-credentials" in secret_rules
    for finding in by_scanner["GITLEAKS"].findings:
        assert fake_gcp not in finding.description
        assert "s3cr3tPass123" not in finding.description


def test_additional_multilang_sca_and_cloud_secret_rules(tmp_path: Path) -> None:
    (tmp_path / "RepoDao.java").write_text(
        "\n".join(
            [
                "public class RepoDao {",
                "  Object run(java.sql.Statement st, String u, java.io.InputStream inp)"
                " throws Exception {",
                '    st.executeQuery("SELECT * FROM users WHERE name = \'" + u + "\'");',
                "    return new ObjectInputStream(inp);",
                "  }",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "client.js").write_text(
        "\n".join(
            [
                "const opts = { rejectUnauthorized: false };",
                "const fn = new Function('return 1');",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  api:\n    network_mode: host\n",
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text("aiohttp==3.9.1\n", encoding="utf-8")
    (tmp_path / "package.json").write_text(
        '{"name": "app", "dependencies": {"serialize-javascript": "2.1.0", "ws": "8.16.0"}}\n',
        encoding="utf-8",
    )
    (tmp_path / "pom.xml").write_text(
        """<project><dependencies>
          <dependency>
            <groupId>org.springframework.security</groupId>
            <artifactId>spring-security-web</artifactId>
            <version>6.2.0</version>
          </dependency>
        </dependencies></project>""",
        encoding="utf-8",
    )
    fake_hf = "hf_" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
    fake_sg = "SG." + "abcdefghijklmnop" + "." + "qrstuvwxyz123456"
    fake_az = (
        "DefaultEndpointsProtocol=https;AccountName=demo;"
        "AccountKey=AbCdEfGhIjKlMnOpQrStUvWxYz012345=="
    )
    (tmp_path / "tokens.yml").write_text(
        f'HF_TOKEN: "{fake_hf}"\nSG_KEY: "{fake_sg}"\nAZURE: "{fake_az}"\n',
        encoding="utf-8",
    )

    results = run_whitebox_scanners(tmp_path, prefer_cli=False)
    by_scanner = {r.scanner: r for r in results}

    semgrep_rules = {f.rule_id for f in by_scanner["SEMGREP"].findings}
    assert "java.lang.security.audit.sqli-formatted-statement" in semgrep_rules
    assert "java.lang.security.deserialization.objectinputstream" in semgrep_rules
    assert "javascript.node.security.tls-reject-unauthorized-false" in semgrep_rules
    assert "javascript.lang.security.audit.new-function-eval" in semgrep_rules
    assert "yaml.docker.security.host-network-mode" in semgrep_rules

    trivy_cves = {f.rule_id for f in by_scanner["TRIVY"].findings}
    assert "CVE-2024-23334" in trivy_cves
    assert "CVE-2020-7660" in trivy_cves
    assert "CVE-2024-37890" in trivy_cves
    assert "CVE-2024-38821" in trivy_cves

    secret_rules = {f.rule_id for f in by_scanner["GITLEAKS"].findings}
    assert "gitleaks.huggingface-token" in secret_rules
    assert "gitleaks.sendgrid-api-key" in secret_rules
    assert "gitleaks.azure-storage-connection" in secret_rules
    for finding in by_scanner["GITLEAKS"].findings:
        assert fake_hf not in finding.description
        assert fake_sg not in finding.description
        assert "AbCdEfGhIjKlMnOpQrStUvWxYz012345==" not in finding.description


def test_whitebox_profiles_and_lockfile_fallback_metadata(tmp_path: Path) -> None:
    (tmp_path / "ui.tsx").write_text(
        "export const Bad = () => <div dangerouslySetInnerHTML={{__html: 'x'}} />;\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text("eval('2+2')\n", encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "sample",
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/lodash": {"version": "4.17.20"},
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "uv.lock").write_text(
        'version = 1\n\n[[package]]\nname = "urllib3"\nversion = "1.26.17"\n',
        encoding="utf-8",
    )

    passive_results = {
        r.scanner: r for r in run_whitebox_scanners(tmp_path, profile="PASSIVE", prefer_cli=True)
    }
    safe_results = {
        r.scanner: r for r in run_whitebox_scanners(tmp_path, profile="SAFE", prefer_cli=False)
    }

    passive_rules = {f.rule_id for f in passive_results["SEMGREP"].findings}
    safe_rules = {f.rule_id for f in safe_results["SEMGREP"].findings}
    assert "python.lang.security.audit.eval-exec-detected" in passive_rules
    assert "javascript.browser.security.dom-xss-sink" not in passive_rules
    assert "javascript.browser.security.dom-xss-sink" in safe_rules

    trivy_res = passive_results["TRIVY"]
    assert trivy_res.fallback_used is True
    assert trivy_res.fallback_reason is not None and "PASSIVE" in trivy_res.fallback_reason
    assert trivy_res.advisory_db_version == "2026.12.05-30cve-offline-fallback"
    dep_names = {d.name for d in trivy_res.dependencies}
    assert "lodash" in dep_names
    assert "urllib3" in dep_names
    cves = {f.rule_id for f in trivy_res.findings}
    assert "CVE-2021-23337" in cves
    assert "CVE-2023-45803" in cves

