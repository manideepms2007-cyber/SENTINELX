"""Trivy SCA dependency manifest/lockfile parser and vulnerability matcher."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
import tomllib
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from sentinelx_security.scanners.container_sandbox import (
    build_host_preexec_limits,
    sandbox_policy_for_scan,
)
from sentinelx_security.scanners.models import (
    DependencyComponent,
    NormalizedFinding,
    ScannerExecutionResult,
    iter_repository_files,
    safe_subprocess_env,
)

MANIFEST_NAMES = {
    "requirements.txt",
    "package.json",
    "package-lock.json",
    "pom.xml",
    "pyproject.toml",
    "uv.lock",
}
BUILTIN_ADVISORY_CATALOG_VERSION = "2026.12.05-30cve-offline-fallback"
BUILTIN_ADVISORY_CATALOG_UPDATED_AT = "2026-12-05T00:00:00Z"


@dataclass(frozen=True)
class CveAdvisory:
    ecosystem: str
    package: str
    fixed_below: str
    cve_id: str
    severity: str
    cvss: float
    title: str
    cwe_id: str


ADVISORY_CATALOG: tuple[CveAdvisory, ...] = (
    CveAdvisory("pypi", "pyyaml", "5.4", "CVE-2020-14343", "CRITICAL", 9.8,
                "Arbitrary code execution via FullLoader in PyYAML < 5.4", "CWE-502"),
    CveAdvisory("pypi", "urllib3", "2.0.7", "CVE-2023-45803", "MEDIUM", 5.9,
                "Request body leak across cross-origin redirect in urllib3 < 2.0.7", "CWE-200"),
    CveAdvisory("pypi", "requests", "2.32.0", "CVE-2024-35195", "MEDIUM", 5.6,
                "Session verify=False TLS bypass reuse in requests < 2.32.0", "CWE-295"),
    CveAdvisory("pypi", "cryptography", "42.0.5", "CVE-2024-26130", "HIGH", 7.5,
                "NULL pointer dereference parsing PKCS12 in cryptography < 42.0.5", "CWE-476"),
    CveAdvisory("pypi", "django", "4.2.11", "CVE-2024-27351", "HIGH", 7.5,
                "ReDoS in django.utils.text.Truncator before Django 4.2.11", "CWE-1333"),
    CveAdvisory("pypi", "flask", "2.3.2", "CVE-2023-30861", "HIGH", 7.5,
                "Session cookie disclosure on Vary: Cookie in Flask < 2.3.2", "CWE-539"),
    CveAdvisory("pypi", "pillow", "10.2.0", "CVE-2024-28219", "HIGH", 7.5,
                "Buffer overflow in Pillow image codec < 10.2.0", "CWE-120"),
    CveAdvisory("pypi", "jinja2", "3.1.4", "CVE-2024-34064", "MEDIUM", 6.1,
                "XSS via xmlattr filter in Jinja2 < 3.1.4", "CWE-79"),
    CveAdvisory("pypi", "werkzeug", "3.0.3", "CVE-2024-34069", "HIGH", 7.5,
                "Remote code execution via debugger in Werkzeug < 3.0.3", "CWE-94"),
    CveAdvisory("pypi", "fastapi", "0.109.1", "CVE-2024-24762", "HIGH", 7.5,
                "Multipart boundary ReDoS in FastAPI/python-multipart < 0.109.1", "CWE-1333"),
    CveAdvisory("pypi", "aiohttp", "3.9.4", "CVE-2024-23334", "HIGH", 7.5,
                "Directory path traversal when follow_symlinks=True in aiohttp < 3.9.4", "CWE-22"),
    CveAdvisory("pypi", "starlette", "0.40.0", "CVE-2024-47874", "HIGH", 7.5,
                "Unbounded multipart form DoS in starlette < 0.40.0", "CWE-400"),
    CveAdvisory("pypi", "setuptools", "70.0.0", "CVE-2024-6345", "HIGH", 8.8,
                "RCE via package_index download in setuptools < 70.0.0", "CWE-94"),
    CveAdvisory("pypi", "certifi", "2024.7.4", "CVE-2024-39689", "MEDIUM", 5.9,
                "Untrusted GLOBALTRUST root certificates in certifi < 2024.7.4", "CWE-295"),
    CveAdvisory("npm", "lodash", "4.17.21", "CVE-2021-23337", "HIGH", 7.2,
                "Command injection in lodash.template < 4.17.21", "CWE-94"),
    CveAdvisory("npm", "minimist", "1.2.6", "CVE-2021-44906", "CRITICAL", 9.8,
                "Prototype pollution in minimist < 1.2.6", "CWE-1321"),
    CveAdvisory("npm", "tar", "6.2.1", "CVE-2024-28863", "MEDIUM", 6.5,
                "Denial of service via nested tarball paths in tar < 6.2.1", "CWE-400"),
    CveAdvisory("npm", "serialize-javascript", "3.1.0", "CVE-2020-7660", "HIGH", 8.1,
                "Arbitrary code execution in serialize-javascript < 3.1.0", "CWE-94"),
    CveAdvisory("npm", "semver", "7.5.2", "CVE-2022-25883", "HIGH", 7.5,
                "Regular expression denial of service in semver < 7.5.2", "CWE-1333"),
    CveAdvisory("npm", "tough-cookie", "4.1.3", "CVE-2023-26136", "HIGH", 7.5,
                "Prototype pollution in CookieJar parsing in tough-cookie < 4.1.3", "CWE-1321"),
    CveAdvisory("npm", "ws", "8.17.1", "CVE-2024-37890", "HIGH", 7.5,
                "Denial of service via excessive HTTP headers in ws < 8.17.1", "CWE-476"),
    CveAdvisory("npm", "axios", "1.6.0", "CVE-2023-45857", "MEDIUM", 6.5,
                "Cross-site XSRF token exposure in axios < 1.6.0", "CWE-352"),
    CveAdvisory("npm", "express", "4.19.2", "CVE-2024-29041", "MEDIUM", 6.1,
                "Open redirect vulnerability in express < 4.19.2", "CWE-601"),
    CveAdvisory("npm", "jsonwebtoken", "9.0.0", "CVE-2022-23529", "HIGH", 7.6,
                "Insecure key verification in jsonwebtoken < 9.0.0", "CWE-347"),
    CveAdvisory("maven", "org.apache.logging.log4j:log4j-core", "2.17.1", "CVE-2021-44228",
                "CRITICAL", 10.0, "Log4Shell JNDI remote code execution < 2.17.1", "CWE-502"),
    CveAdvisory("maven", "org.apache.commons:commons-text", "1.10.0", "CVE-2022-42889",
                "CRITICAL", 9.8, "Text4Shell script/dns interpolation RCE < 1.10.0", "CWE-94"),
    CveAdvisory("maven", "com.fasterxml.jackson.core:jackson-databind", "2.15.0",
                "CVE-2022-42003", "HIGH", 7.5,
                "Deeply nested wrapper DoS in jackson-databind < 2.15.0", "CWE-502"),
    CveAdvisory("maven", "org.springframework:spring-webmvc", "6.1.14", "CVE-2024-38816",
                "HIGH", 7.5, "Path traversal via static RouterFunctions < 6.1.14", "CWE-22"),
    CveAdvisory("maven", "org.springframework.security:spring-security-web", "6.3.4",
                "CVE-2024-38821", "HIGH", 7.5,
                "Authorization bypass on static resource handling < 6.3.4", "CWE-285"),
    CveAdvisory("maven", "com.h2database:h2", "2.2.220", "CVE-2022-45868", "HIGH", 8.8,
                "Remote code execution via unsafe JDBC driver console in H2 < 2.2.220", "CWE-94"),
)


def _version_tuple(raw: str) -> tuple[int, ...] | None:
    cleaned = re.sub(r"^[~^>=<\s]+", "", raw.strip())
    if not cleaned or "${" in cleaned:
        return None
    parts = re.findall(r"\d+", cleaned.split("-", 1)[0].split("+", 1)[0])
    if not parts:
        return None
    return tuple(int(p) for p in parts[:4])


def _is_below(installed: str, threshold: str) -> bool:
    inst = _version_tuple(installed)
    thr = _version_tuple(threshold)
    if inst is None or thr is None:
        return False
    max_len = max(len(inst), len(thr))
    padded_i = inst + (0,) * (max_len - len(inst))
    padded_t = thr + (0,) * (max_len - len(thr))
    return padded_i < padded_t


def _extract_concrete_version(raw: str) -> str | None:
    cleaned = re.sub(r"^[~^>=<!=\s]+", "", raw.strip())
    if not cleaned or "${" in cleaned:
        return None
    match = re.search(r"\d+(?:\.[A-Za-z0-9_+.-]+)?", cleaned)
    if not match:
        return None
    return match.group(0).split(",", 1)[0].strip()


def _parse_requirements(text: str, rel_path: str) -> list[DependencyComponent]:
    comps: list[DependencyComponent] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.split("#", 1)[0].strip()
        if not stripped or stripped.startswith("-"):
            continue
        match = re.match(
            r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=|>|<)\s*([^;\s,]+)",
            stripped,
        )
        if match:
            name = match.group(1).lower()
            ver = _extract_concrete_version(match.group(2))
            if ver:
                comps.append(
                    DependencyComponent("pypi", name, ver, f"pkg:pypi/{name}@{ver}", rel_path, idx)
                )
    return comps


def _parse_pyproject_toml(text: str, rel_path: str) -> list[DependencyComponent]:
    comps: list[DependencyComponent] = []
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return comps
    project = data.get("project")
    if not isinstance(project, dict):
        return comps

    lines = text.splitlines()
    specifiers: list[str] = []
    deps = project.get("dependencies")
    if isinstance(deps, list):
        specifiers.extend(str(item) for item in deps if isinstance(item, str))
    opt_deps = project.get("optional-dependencies")
    if isinstance(opt_deps, dict):
        for group_items in opt_deps.values():
            if isinstance(group_items, list):
                specifiers.extend(str(item) for item in group_items if isinstance(item, str))

    for spec in specifiers:
        match = re.match(
            r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=|>|<)\s*([^;\s,]+)",
            spec,
        )
        if not match:
            continue
        name = match.group(1).lower()
        ver = _extract_concrete_version(match.group(2))
        if not ver:
            continue
        line_num = next((i for i, ln in enumerate(lines, 1) if name in ln.lower()), 1)
        comps.append(
            DependencyComponent("pypi", name, ver, f"pkg:pypi/{name}@{ver}", rel_path, line_num)
        )
    return comps


def _parse_package_json(text: str, rel_path: str) -> list[DependencyComponent]:
    comps: list[DependencyComponent] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return comps
    lines = text.splitlines()
    for section in ("dependencies", "devDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for pkg, raw_ver in deps.items():
            clean_ver = _extract_concrete_version(str(raw_ver))
            if not clean_ver:
                continue
            line_num = next((i for i, ln in enumerate(lines, 1) if f'"{pkg}"' in ln), 1)
            purl_name = pkg.replace("@", "%40") if pkg.startswith("@") else pkg
            comps.append(
                DependencyComponent(
                    "npm", pkg, clean_ver, f"pkg:npm/{purl_name}@{clean_ver}", rel_path, line_num
                )
            )
    return comps


def _parse_pom_xml(text: str, rel_path: str) -> list[DependencyComponent]:
    comps: list[DependencyComponent] = []
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return comps
    ns_prefix = ""
    if root.tag.startswith("{"):
        ns_prefix = root.tag.split("}", 1)[0] + "}"
    props: dict[str, str] = {}
    props_el = root.find(f"{ns_prefix}properties")
    if props_el is not None:
        for child in props_el:
            tag = child.tag.replace(ns_prefix, "")
            if child.text:
                props[tag] = child.text.strip()

    for dep in root.findall(f".//{ns_prefix}dependency"):
        g_el = dep.find(f"{ns_prefix}groupId")
        a_el = dep.find(f"{ns_prefix}artifactId")
        v_el = dep.find(f"{ns_prefix}version")
        if g_el is None or a_el is None or v_el is None:
            continue
        group_id = (g_el.text or "").strip()
        artifact_id = (a_el.text or "").strip()
        version = (v_el.text or "").strip()
        if version.startswith("${") and version.endswith("}"):
            version = props.get(version[2:-1], version)
        if not group_id or not artifact_id or "${" in version:
            continue
        coord = f"{group_id}:{artifact_id}"
        comps.append(
            DependencyComponent(
                "maven",
                coord,
                version,
                f"pkg:maven/{group_id}/{artifact_id}@{version}",
                rel_path,
                None,
            )
        )
    return comps


def _parse_package_lock(text: str, rel_path: str) -> list[DependencyComponent]:
    comps: list[DependencyComponent] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return comps
    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_path, info in packages.items():
            if not pkg_path or not isinstance(info, dict):
                continue
            pkg_name = pkg_path.split("node_modules/")[-1].strip()
            ver = _extract_concrete_version(str(info.get("version", "")))
            if pkg_name and ver:
                purl_name = pkg_name.replace("@", "%40") if pkg_name.startswith("@") else pkg_name
                comps.append(
                    DependencyComponent(
                        "npm", pkg_name, ver, f"pkg:npm/{purl_name}@{ver}", rel_path, None
                    )
                )
    return comps


def _parse_uv_lock(text: str, rel_path: str) -> list[DependencyComponent]:
    comps: list[DependencyComponent] = []
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return comps
    for pkg in data.get("package", []) or []:
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name", "")).strip()
        ver = _extract_concrete_version(str(pkg.get("version", "")))
        if name and ver:
            comps.append(
                DependencyComponent(
                    "pypi", name, ver, f"pkg:pypi/{name.lower()}@{ver}", rel_path, None
                )
            )
    return comps


def _run_cli(
    trivy_bin: str,
    repo_dir: Path,
    start: float,
    *,
    timeout_s: int = 90,
) -> tuple[ScannerExecutionResult | None, str | None]:
    cmd = [trivy_bin, "fs", "--format", "json", "--scanners", "vuln", "--quiet", str(repo_dir)]
    try:
        proc = subprocess.run(
            cmd,
            env=safe_subprocess_env(),
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
            preexec_fn=build_host_preexec_limits(sandbox_policy_for_scan("WHITEBOX")),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"Trivy CLI execution failed ({type(exc).__name__})"
    if proc.returncode != 0 or not proc.stdout.strip():
        return None, f"Trivy CLI exited with code {proc.returncode}"
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None, "Trivy CLI produced malformed JSON output"

    meta = payload.get("Metadata") or {}
    db_meta = meta.get("VulnerabilityDB") or {}
    db_ver = str(db_meta.get("Version") or meta.get("Version") or "trivy-cli")
    db_updated = str(db_meta.get("UpdatedAt") or "") or None

    findings: list[NormalizedFinding] = []
    deps: list[DependencyComponent] = []
    for result in payload.get("Results", []):
        target = str(result.get("Target", "manifest"))
        for vuln in result.get("Vulnerabilities", []) or []:
            pkg = str(vuln.get("PkgName", "package"))
            installed = str(vuln.get("InstalledVersion", "0"))
            fixed = str(vuln.get("FixedVersion", "")) or None
            purl = str(vuln.get("PkgID", f"pkg:generic/{pkg}@{installed}"))
            sev = str(vuln.get("Severity", "MEDIUM")).upper()
            if sev not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}:
                sev = "MEDIUM"
            findings.append(
                NormalizedFinding(
                    scanner="TRIVY",
                    scan_type="SCA",
                    rule_id=str(vuln.get("VulnerabilityID", "TRIVY-CVE")),
                    title=str(vuln.get("Title", f"Vulnerable package {pkg}@{installed}"))[:195],
                    description=str(vuln.get("Description", "Outdated vulnerable dependency.")),
                    severity=sev,
                    cvss_score=float(
                        (vuln.get("CVSS", {}) or {}).get("nvd", {}).get("V3Score", 7.0)
                    ),
                    cwe_id=(vuln.get("CweIDs") or [None])[0],
                    owasp_category="A06:2021-Vulnerable and Outdated Components",
                    file_path=target,
                    line_number=None,
                    package_purl=purl,
                    fixed_version=fixed,
                    remediation=(
                        f"Upgrade {pkg} to {fixed}." if fixed else "Upgrade to patched release."
                    ),
                    category="DEPENDENCY_TESTING",
                ).with_fingerprint()
            )
            deps.append(DependencyComponent("sca", pkg, installed, purl, target))

    elapsed_ms = int((time.perf_counter() - start) * 1000)
    return (
        ScannerExecutionResult(
            scanner="TRIVY",
            scan_type="SCA",
            mode="CLI",
            exit_code=proc.returncode,
            duration_ms=elapsed_ms,
            files_scanned=len(payload.get("Results", [])),
            findings=findings,
            dependencies=deps,
            raw_payload={"mode": "CLI", "results": [f.to_dict() for f in findings]},
            fallback_used=False,
            advisory_db_version=db_ver,
            advisory_db_updated_at=db_updated,
        ).finalized(),
        None,
    )


def run_trivy_scan(
    repo_dir: Path,
    prefer_cli: bool = True,
    *,
    profile: str = "SAFE",
    max_files: int | None = None,
    timeout_s: int = 90,
) -> ScannerExecutionResult:
    """Runs Trivy CLI when permitted by profile & installed, or partial offline manifest SCA."""
    start = time.perf_counter()
    normalized_profile = profile.strip().upper()
    cli_allowed = prefer_cli and normalized_profile != "PASSIVE"
    fallback_reason: str | None = None
    if normalized_profile == "PASSIVE":
        fallback_reason = (
            "PASSIVE profile uses offline manifest matching without Trivy CLI DB calls"
        )
    elif cli_allowed:
        trivy_bin = shutil.which("trivy")
        if trivy_bin:
            cli_res, cli_err = _run_cli(trivy_bin, repo_dir, start, timeout_s=timeout_s)
            if cli_res is not None:
                return cli_res
            fallback_reason = cli_err
        else:
            fallback_reason = "Trivy CLI not installed; using partial 30-CVE built-in catalog"
    else:
        fallback_reason = "prefer_cli=False; using partial 30-CVE built-in catalog"

    files_scanned = 0
    dependencies: list[DependencyComponent] = []
    findings: list[NormalizedFinding] = []
    for file_path, rel_path in iter_repository_files(
        repo_dir, exact_names=MANIFEST_NAMES, max_files=max_files
    ):
        files_scanned += 1
        try:
            text = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if file_path.name == "requirements.txt":
            dependencies.extend(_parse_requirements(text, rel_path))
        elif file_path.name == "pyproject.toml":
            dependencies.extend(_parse_pyproject_toml(text, rel_path))
        elif file_path.name == "uv.lock":
            dependencies.extend(_parse_uv_lock(text, rel_path))
        elif file_path.name == "package.json":
            dependencies.extend(_parse_package_json(text, rel_path))
        elif file_path.name == "package-lock.json":
            dependencies.extend(_parse_package_lock(text, rel_path))
        elif file_path.name == "pom.xml":
            dependencies.extend(_parse_pom_xml(text, rel_path))

    for comp in dependencies:
        for adv in ADVISORY_CATALOG:
            if comp.ecosystem != adv.ecosystem:
                continue
            if comp.name.lower() != adv.package.lower():
                continue
            if _is_below(comp.version, adv.fixed_below):
                findings.append(
                    NormalizedFinding(
                        scanner="TRIVY",
                        scan_type="SCA",
                        rule_id=adv.cve_id,
                        title=f"{adv.cve_id}: {comp.name}@{comp.version} (< {adv.fixed_below})",
                        description=adv.title,
                        severity=adv.severity,
                        cvss_score=adv.cvss,
                        cwe_id=adv.cwe_id,
                        owasp_category="A06:2021-Vulnerable and Outdated Components",
                        file_path=comp.file_path,
                        line_number=comp.line_number,
                        package_purl=comp.purl,
                        fixed_version=adv.fixed_below,
                        remediation=f"Upgrade {comp.name} to >= {adv.fixed_below}.",
                        category="DEPENDENCY_TESTING",
                    ).with_fingerprint()
                )

    elapsed_ms = int((time.perf_counter() - start) * 1000)
    return ScannerExecutionResult(
        scanner="TRIVY",
        scan_type="SCA",
        mode="BUILTIN_MANIFEST_SCA",
        exit_code=0,
        duration_ms=elapsed_ms,
        files_scanned=files_scanned,
        findings=findings,
        dependencies=dependencies,
        raw_payload={
            "mode": "BUILTIN_MANIFEST_SCA",
            "profile": normalized_profile,
            "files_scanned": files_scanned,
            "dependencies_count": len(dependencies),
            "findings_count": len(findings),
            "dependencies": [d.to_dict() for d in dependencies[:200]],
            "results": [f.to_dict() for f in findings],
        },
        fallback_used=True,
        fallback_reason=fallback_reason,
        advisory_db_version=BUILTIN_ADVISORY_CATALOG_VERSION,
        advisory_db_updated_at=BUILTIN_ADVISORY_CATALOG_UPDATED_AT,
    ).finalized()
