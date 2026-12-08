"""Context-Driven ASPM Correlator: Reachability, EPSS/CISA KEV, and Code-to-Runtime Linking."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, replace
from pathlib import Path
from urllib.parse import urlparse

from sentinelx_security.scanners.models import (
    NormalizedFinding,
    ScannerExecutionResult,
    iter_repository_files,
)

# Deterministic offline-safe threat exploitability registry:
# CVE -> (epss_probability_0_to_1, in_cisa_kev)
_CVE_EXPLOIT_INTEL: dict[str, tuple[float, bool]] = {
    "CVE-2021-44228": (0.976, True),
    "CVE-2020-14343": (0.892, False),
    "CVE-2021-23337": (0.784, False),
    "CVE-2021-44906": (0.742, False),
    "CVE-2024-6345": (0.695, False),
    "CVE-2024-34069": (0.625, False),
    "CVE-2022-23529": (0.580, False),
    "CVE-2024-24762": (0.440, False),
    "CVE-2023-45803": (0.415, False),
    "CVE-2024-23334": (0.520, False),
    "CVE-2024-26130": (0.360, False),
    "CVE-2023-30861": (0.390, False),
    "CVE-2024-28219": (0.310, False),
    "CVE-2024-27351": (0.285, False),
    "CVE-2024-47874": (0.340, False),
    "CVE-2023-26136": (0.460, False),
    "CVE-2023-45857": (0.430, False),
    "CVE-2024-37890": (0.375, False),
    "CVE-2020-7660": (0.670, False),
    "CVE-2022-25883": (0.310, False),
}

_PACKAGE_ALIASES: dict[str, tuple[str, ...]] = {
    "pyyaml": ("yaml",),
    "pillow": ("pil",),
    "org.apache.logging.log4j:log4j-core": ("org.apache.logging.log4j", "logmanager"),
    "log4j-core": ("org.apache.logging.log4j", "logmanager"),
    "serialize-javascript": ("serialize-javascript", "serialize"),
    "tough-cookie": ("tough-cookie", "cookiejar"),
}

_JS_IMPORT_RE = re.compile(
    r"""(?:import\s+.*?\s+from\s+['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\))"""
)
_JS_ROUTE_RE = re.compile(
    r"""(?:app|router)\.(?:get|post|put|patch|delete|all)\(\s*['"](/[^'"]*)['"]"""
)
_JAVA_IMPORT_RE = re.compile(r"^\s*import\s+(?:static\s+)?([A-Za-z0-9_.]+)", re.MULTILINE)
_JAVA_MAPPING_RE = re.compile(
    r"""@(?:Request|Get|Post|Put|Patch|Delete)Mapping\(\s*(?:value\s*=\s*)?['"](/[^'"]*)['"]"""
)
_PY_ROUTE_DECORATOR_RE = re.compile(
    r"""@(?:app|router|bp|blueprint)\.(?:get|post|put|patch|delete|route)\(\s*['"](/[^'"]*)['"]"""
)


@dataclass(frozen=True)
class RepoCallGraphContext:
    """Static import, sink invocation, and route-declaration context extracted from repo source."""

    source_files_inspected: int
    imported_modules: frozenset[str]
    called_modules: frozenset[str]
    file_routes: dict[str, list[str]]
    route_to_files: dict[str, list[str]]


def analyze_repository_context(repo_dir: Path, *, max_files: int = 400) -> RepoCallGraphContext:
    """Extracts static imports, module invocations, and HTTP route declarations from a codebase."""
    imported: set[str] = set()
    called: set[str] = set()
    file_routes: dict[str, list[str]] = {}
    route_to_files: dict[str, list[str]] = {}
    inspected = 0

    for path, rel_path in iter_repository_files(
        repo_dir,
        allowed_suffixes={".py", ".js", ".jsx", ".ts", ".tsx", ".java"},
        max_files=max_files,
    ):
        lower_rel = rel_path.lower()
        is_test_file = (
            "/test" in lower_rel
            or lower_rel.startswith("tests/")
            or "_test." in lower_rel
        )
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        inspected += 1
        suffix = path.suffix.lower()
        routes: list[str] = []

        if suffix == ".py":
            py_imp, py_call = _extract_python_usage(text)
            if not is_test_file:
                imported.update(py_imp)
                called.update(py_call)
            routes = _PY_ROUTE_DECORATOR_RE.findall(text)
        elif suffix in {".js", ".jsx", ".ts", ".tsx"}:
            for g1, g2 in _JS_IMPORT_RE.findall(text):
                pkg = _normalize_pkg_token(g1 or g2)
                if pkg and not is_test_file:
                    imported.add(pkg)
                    if f"{pkg}(" in text.lower() or f"{pkg}." in text.lower():
                        called.add(pkg)
            routes = _JS_ROUTE_RE.findall(text)
        elif suffix == ".java":
            for match in _JAVA_IMPORT_RE.findall(text):
                low = match.lower()
                if not is_test_file:
                    imported.add(low)
                    imported.add(low.rsplit(".", 1)[0])
                    tail = low.rsplit(".", 1)[-1]
                    if f"{tail}." in text.lower() or f"{tail}(" in text.lower():
                        called.add(low)
                        called.add(low.rsplit(".", 1)[0])
            routes = _JAVA_MAPPING_RE.findall(text)

        if routes:
            clean_routes = sorted(set(routes))
            file_routes[rel_path] = clean_routes
            for r in clean_routes:
                route_to_files.setdefault(r, []).append(rel_path)

    return RepoCallGraphContext(
        source_files_inspected=inspected,
        imported_modules=frozenset(imported),
        called_modules=frozenset(called),
        file_routes=file_routes,
        route_to_files=route_to_files,
    )


def _extract_python_usage(source: str) -> tuple[set[str], set[str]]:
    imported: set[str] = set()
    called: set[str] = set()
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return imported, called

    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0].lower()
                imported.add(root)
                aliases[alias.asname or root] = root
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".", 1)[0].lower()
            imported.add(root)
            for alias in node.names:
                aliases[alias.asname or alias.name] = root
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                target = aliases.get(node.func.value.id, node.func.value.id.lower())
                if target in imported:
                    called.add(target)
            elif isinstance(node.func, ast.Name) and node.func.id in aliases:
                called.add(aliases[node.func.id])
    return imported, called


def _normalize_pkg_token(raw: str) -> str:
    cleaned = raw.strip().lower()
    if cleaned.startswith("."):
        return ""
    if cleaned.startswith("@"):
        parts = cleaned.split("/")
        return "/".join(parts[:2]) if len(parts) >= 2 else cleaned
    return cleaned.split("/", 1)[0]


def _extract_pkg_name(finding: NormalizedFinding) -> str:
    purl = (finding.package_purl or "").strip()
    if purl.startswith("pkg:"):
        without_ver = purl.split("@", 1)[0]
        parts = without_ver.split("/", 2)
        if len(parts) >= 2:
            if without_ver.startswith("pkg:maven/") and len(parts) == 3:
                return f"{parts[1]}:{parts[2]}".lower()
            return parts[-1].replace("%40", "@").lower()
    return ""


def _estimate_epss_and_kev(finding: NormalizedFinding) -> tuple[float, bool]:
    rule_upper = (finding.rule_id or "").upper()
    if rule_upper in _CVE_EXPLOIT_INTEL:
        return _CVE_EXPLOIT_INTEL[rule_upper]

    cwe = (finding.cwe_id or "").upper()
    scan_type = finding.scan_type.upper()
    if scan_type in {"API_SECURITY", "DAST", "OWASP_ZAP", "AI_LLM_SECURITY"}:
        if any(tag in rule_upper for tag in ("BFLA", "JWT", "ALG-NONE", "PROMPT", "TOOL-MISUSE")):
            return 0.72, False
        if "BOLA" in rule_upper or "XSS" in rule_upper or "DOTENV" in rule_upper:
            return 0.58, False
        return 0.34, False

    if any(code in cwe for code in ("CWE-95", "CWE-89", "CWE-78", "CWE-502", "CWE-798")):
        return 0.65, False
    if "CWE-79" in cwe or "CWE-285" in cwe or "CWE-639" in cwe:
        return 0.48, False
    return 0.18, False


def _determine_reachability(
    finding: NormalizedFinding,
    repo_ctx: RepoCallGraphContext | None,
) -> str:
    scan_type = finding.scan_type.upper()
    runtime_types = {"API_SECURITY", "DAST", "OWASP_ZAP", "AI_LLM_SECURITY"}
    if scan_type in runtime_types or finding.endpoint_url:
        return "RUNTIME_EXPOSED"

    if scan_type == "SCA":
        if repo_ctx is None or repo_ctx.source_files_inspected == 0:
            return "UNKNOWN_STATIC"
        pkg = _extract_pkg_name(finding)
        if not pkg:
            return "UNKNOWN_STATIC"
        candidates = (pkg, *_PACKAGE_ALIASES.get(pkg, ()))
        if any(
            any(tok == mod or mod.startswith(f"{tok}.") for mod in repo_ctx.called_modules)
            for tok in candidates
        ):
            return "REACHABLE_IN_ENTRYPATH"
        if any(
            any(tok == mod or mod.startswith(f"{tok}.") for mod in repo_ctx.imported_modules)
            for tok in candidates
        ):
            return "IMPORTED_IN_REPO"
        return "UNREACHABLE_UNUSED"

    if scan_type in {"SAST", "SECRET"}:
        if repo_ctx and finding.file_path and finding.file_path in repo_ctx.file_routes:
            return "REACHABLE_ROUTE_HANDLER"
        return "ACTIVE_CODE_SINK"

    return "ACTIVE_CODE_SINK"


def _compute_aspm_score_and_tier(
    *,
    finding: NormalizedFinding,
    reachability: str,
    epss: float,
    in_kev: bool,
    internet_facing: bool,
    linked_endpoints: list[str],
) -> tuple[float, str]:
    base_cvss = float(finding.cvss_score or 5.0)
    score = base_cvss * 7.5
    score += epss * 22.0
    if in_kev:
        score += 20.0
    if internet_facing:
        score += 6.0
    if linked_endpoints:
        score += 10.0

    if reachability == "RUNTIME_EXPOSED":
        score += 12.0
    elif reachability in {"REACHABLE_IN_ENTRYPATH", "REACHABLE_ROUTE_HANDLER"}:
        score += 10.0
    elif reachability == "UNREACHABLE_UNUSED":
        score -= 28.0

    clamped = round(max(1.0, min(100.0, score)), 1)
    if (in_kev and reachability != "UNREACHABLE_UNUSED") or clamped >= 85.0:
        return clamped, "TIER_1_EMERGENCY"
    if clamped >= 65.0:
        return clamped, "TIER_2_HIGH"
    if clamped >= 40.0 and reachability != "UNREACHABLE_UNUSED":
        return clamped, "TIER_3_STANDARD"
    return clamped, "TIER_4_BACKLOG"


def correlate_and_enrich_results(
    results: list[ScannerExecutionResult],
    *,
    repo_dir: Path | None = None,
    dast_findings: list[NormalizedFinding] | None = None,
    internet_facing: bool = True,
) -> tuple[list[ScannerExecutionResult], dict[str, object]]:
    """Enriches scanner results with reachability, EPSS/CISA KEV, ASPM tiers, and links."""
    repo_ctx = analyze_repository_context(repo_dir) if repo_dir is not None else None

    runtime_endpoints: list[str] = []
    for item in results:
        for finding in item.findings:
            if finding.endpoint_url:
                runtime_endpoints.append(finding.endpoint_url)
    for ext in dast_findings or []:
        if ext.endpoint_url:
            runtime_endpoints.append(ext.endpoint_url)

    enriched_results: list[ScannerExecutionResult] = []
    tier_counts = {
        "TIER_1_EMERGENCY": 0,
        "TIER_2_HIGH": 0,
        "TIER_3_STANDARD": 0,
        "TIER_4_BACKLOG": 0,
    }
    kev_count = 0
    reachable_sca = 0
    unreachable_sca = 0
    code_to_runtime_links: list[dict[str, object]] = []

    for res in results:
        updated_findings: list[NormalizedFinding] = []
        for f in res.findings:
            reachability = _determine_reachability(f, repo_ctx)
            epss, in_kev = _estimate_epss_and_kev(f)
            linked: list[str] = []
            if repo_ctx and f.file_path and f.file_path in repo_ctx.file_routes:
                routes = repo_ctx.file_routes[f.file_path]
                for ep in runtime_endpoints:
                    ep_path = urlparse(ep).path or "/"
                    if any(r in ep_path for r in routes):
                        linked.append(ep)
                if linked:
                    code_to_runtime_links.append(
                        {
                            "rule_id": f.rule_id,
                            "file_path": f.file_path,
                            "declared_routes": routes,
                            "runtime_endpoints": sorted(set(linked)),
                        }
                    )
            elif f.endpoint_url:
                linked = [f.endpoint_url]

            aspm_score, tier = _compute_aspm_score_and_tier(
                finding=f,
                reachability=reachability,
                epss=epss,
                in_kev=in_kev,
                internet_facing=internet_facing,
                linked_endpoints=linked,
            )

            tier_counts[tier] += 1
            if in_kev:
                kev_count += 1
            if f.scan_type.upper() == "SCA":
                if reachability in {"REACHABLE_IN_ENTRYPATH", "IMPORTED_IN_REPO"}:
                    reachable_sca += 1
                elif reachability == "UNREACHABLE_UNUSED":
                    unreachable_sca += 1

            enriched = replace(
                f,
                reachability_status=reachability,
                epss_score=round(epss, 3),
                in_cisa_kev=in_kev,
                aspm_risk_score=aspm_score,
                aspm_priority_tier=tier,
                correlated_endpoints=sorted(set(linked)),
            )
            updated_findings.append(enriched)

        payload = dict(res.raw_payload)
        if isinstance(payload.get("results"), list):
            payload["results"] = [item.to_dict() for item in updated_findings]

        enriched_res = ScannerExecutionResult(
            scanner=res.scanner,
            scan_type=res.scan_type,
            mode=res.mode,
            exit_code=res.exit_code,
            duration_ms=res.duration_ms,
            files_scanned=res.files_scanned,
            findings=updated_findings,
            dependencies=res.dependencies,
            raw_payload=payload,
            error=res.error,
            fallback_used=res.fallback_used,
            fallback_reason=res.fallback_reason,
            advisory_db_version=res.advisory_db_version,
            advisory_db_updated_at=res.advisory_db_updated_at,
        ).finalized()
        enriched_results.append(enriched_res)

    summary = {
        "tier_breakdown": tier_counts,
        "cisa_kev_count": kev_count,
        "reachable_sca_count": reachable_sca,
        "unreachable_sca_deprioritized_count": unreachable_sca,
        "code_to_runtime_links_count": len(code_to_runtime_links),
        "code_to_runtime_links": code_to_runtime_links[:20],
        "source_files_analyzed": repo_ctx.source_files_inspected if repo_ctx else 0,
    }
    return enriched_results, summary
