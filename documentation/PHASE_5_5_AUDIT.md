# SENTINELX — Repository & Phase 5.5 Baseline Audit Report

**Audit Date:** 2026-12-05
**Audited Baseline:** Git `HEAD` (`b2d817f`) **plus** current working tree (`42` modified tracked files, `17` untracked files delivering Phase 6 DAST/API + Phase 8 Core AI Copilot + expanded Test Library)
**Methodology:** Line-by-line inspection across `backend/`, `qa-engine/`, `security-engine/`, `ai-engine/`, `forensics-engine/`, `frontend/`, `database/`, `docker-compose.yml`, `scripts/`, `.github/`, and `documentation/`, verified against live test suites and Chromium E2E runs.

---

## 1. Reality Check: External Dec 3 Review (`b2d817f`) vs Current Local Workspace

The external architecture review evaluated commit `b2d817f` (Phase 5 baseline). Several items have progressed locally since `b2d817f`, while **all core Phase 5.5 security, reliability, and CI/CD findings remain open and verified in code**:

| Item Flagged in External Review | Status at `b2d817f` | Verified Local Workspace Reality (`2026-12-05`) | Still Requires Phase 5.5? |
|---|---|---|---|
| **1. Scan profiles (`PASSIVE`/`SAFE`/`STANDARD`) unimplemented** | Ignored in `orchestrator.py` | **CONFIRMED OPEN:** White-box (`app.py:241-246`, `orchestrator.py:73-79`) still **completely ignores `profile`**. Black-box (`owasp_zap_adapter.py`, `api_security_adapter.py`) checks `profile == "PASSIVE"` inconsistently (still sends forged JWTs, crawler & CORS headers in `PASSIVE`), and **`SAFE` == `STANDARD`** in built-in scans. | **YES (P0)** |
| **2. Worker trusts caller-supplied `authorized_targets` without auth** | Open in `app.py` | **CONFIRMED OPEN (Critical):** `security-engine/app.py:115-366` has **zero authentication**, `.env.example:21` exposes `VITE_WORKER_BASE_URL=http://localhost:8000`, `_load_guard(authorized_targets)` (`app.py:38-43`) bypasses the local allowlist file with caller inputs, and `owasp_zap_adapter.py:134-153` fetches caller `zap_base_url` without `AllowlistGuard` (SSRF). *(Worse: backend self-service target `/verify` returns the verification token directly in JSON, letting any registered `VIEWER` self-authorize arbitrary targets!)* | **YES (P0)** |
| **3. Trivy fallback limited (static CVE catalog, no freshness/label)** | Limited fallback catalog | **PARTIALLY UPDATED, STILL OPEN:** Expanded to 30 CVEs in `trivy_adapter.py:37-100`; CLI vs fallback distinguished **only** via `mode` string (`"CLI"` vs `"BUILTIN_MANIFEST_SCA"`), `SecurityScanService` never persists `mode`, lockfiles aren't parsed, CLI failure degrades silently with `error=None`, and DB freshness metadata is absent. | **YES (P0)** |
| **4. `ai-engine` only has basic CVSS classification (`baseline.py`)** | `baseline.py` only | **MOVED AHEAD LOCALLY:** Locally added `threat_intel.py`, `code_fixer.py`, `code_optimizer.py`, `copilot_chat.py`, Spring Boot `AiAssistantController`/`Service`, and React `AiCopilotView` (plus `FindingsView` inline fix). However, lacks `OBSERVED`/`HYPOTHESIS` rigor, `pydantic` schema validation, QA log/trace root-cause correlation, AI test generation, and introduces `@Transactional` Hikari pool risk + `FindingsView` bug-tab null crash. | **P0 Bugfix + Phase 8B Expansion** |
| **5. `forensics-engine` only has `hasher.py`** | `hasher.py` only | **CONFIRMED OPEN:** Still strictly standalone `compute_sha256_bytes/file` + `verify_sha256_file` (`31` lines, `1` test); `0` integration with `app.py` or `backend/`. | **Phase 9** |
| **6. Missing GitHub Actions CI (`.github/workflows/`)** | Missing | **CONFIRMED OPEN:** `.github/` contains only local VS Code `modernize/java-upgrade` hook scripts. **Zero CI workflows, zero PR/Issue templates, zero automated PR checks.** | **YES (P0)** |
| **7. Phase 6 DAST & OWASP ZAP** | Future phase | **MOVED AHEAD LOCALLY:** `owasp_zap_adapter.py`, `api_security_adapter.py`, `http_client.py`, `V6` SQL, and UI workbench added locally, **but `ZAP_BASE_URL` is disconnected** in `.env.example`, `application.yml`, and `SecurityEngineClient` so Compose `sentinelx-zap` silently defaults to built-in DAST unless configured manually. | **Wire in Phase 5.5 (P0)** |

---

## 2. Critical Bugs & Security Findings Discovered Across the Stack

### P0 — Must Fix Immediately (Phase 5.5)

1. **Self-Service Target Ownership Bypass (`backend/.../ProjectGovernanceService.java:234-326`, `AuthService.java:94-103`):**
   - Registration grants every unprivileged `VIEWER` a personal workspace with `ORG_ROLE_OWNER`.
   - `requestVerificationChallenge()` returns `verificationToken` directly in HTTP JSON (`VerificationChallengeResponse` and `AssetSummary`), and `verifyAssetOwnership()` only echoes back string equality without verifying `/.well-known/sentinelx-verification.txt`, DNS TXT, or GitHub files — authorizing arbitrary external/internal hosts (`10.x`, `http://0xa9fea9fe`, external domains) against `TargetScopeService`.
2. **Unauthenticated FastAPI Worker & Untrusted `authorized_targets` / `zap_base_url` (`security-engine/app.py`, `owasp_zap_adapter.py:134-153`, `SecurityEngineClient.java`):**
   - Port `:8000` accepts unauthenticated requests and trusts caller-provided `authorized_targets`. Python `AllowlistGuard` (`scope_guard.py:54-123`) matches hostnames only (stripping ports & schemes) and performs no DNS/private IP resolution check.
3. **White-Box & Black-Box Scan Profiles Not Enforced (`orchestrator.py`, `app.py:241-246`, `api_security_adapter.py`, `owasp_zap_adapter.py`):**
   - `WHITE_BOX` drops `payload.profile`. `BLACK_BOX` sends active/crafted JWT & CORS/admin probes during `PASSIVE` and runs identically for `SAFE` and `STANDARD` in built-in adapters.
4. **Hardcoded Development Secrets & Fail-Open JWT Blacklist (`application.yml:14-104`, `AuthProperties.java:35`, `JwtTokenService.java:38-45`, `RedisStateService.java:78-99`, `docker-compose.yml:64-65`):**
   - No fail-closed production check rejects default `JWT_SECRET` or dev DB passwords.
   - `RedisStateService.isAccessTokenRevoked()` catches `RuntimeException` and returns `false` (fail-open), and Redis uses `allkeys-lru` eviction which can evict blacklisted `jti` tokens prematurely.
   - `AuthService.logout()` revokes a submitted refresh token without confirming ownership (`token.user.id == principal.userId`).
5. **`FindingsView` Null-Dereference Runtime Crash (`frontend/src/components/views/FindingsView.tsx:348-364`):**
   - Inside the `QA Defects` (`bugs`) tab, clicking `AI Fix Error` or `Ask AI Chat` accesses `activeVuln.id` instead of `activeBug`, throwing an unhandled `TypeError` when `vulnerabilities` is empty (or targeting the wrong vulnerability when non-empty).
6. **Hikari Connection Exhaustion via `@Transactional` HTTP Calls (`backend/.../AiAssistantService.java:71,107,163,186`):**
   - Holding open PostgreSQL transactions during blocking HTTP calls (`timeout=90s`) on a `maximum-pool-size: 6` Hikari pool enables pool starvation under concurrent AI requests.
7. **Unisolated Host Subprocess Execution & Environment Leakage (`semgrep_adapter.py`, `trivy_adapter.py`, `gitleaks_adapter.py`, `repo_ingestion.py`):**
   - Subprocesses inherit parent `os.environ` (exposing DB passwords / `JWT_SECRET` in child processes) and execute on host OS with no non-root UID drop, resource limits (`RLIMIT_*`/cgroups), `git` global config isolation (`GIT_CONFIG_GLOBAL=NUL`), or repo size caps.
8. **Broken Monitoring Auth, Cross-Tenant Data Hazards & Deleted-Key HTTP 500:**
   - `SecurityConfiguration.java:82-93` exposes `/api/v1/system/databases/health` publicly while blocking `/actuator/prometheus` with `401` (`monitoring/prometheus/prometheus.yml:11`).
   - `JwtAuthenticationFilter.java:125-126` throws `NullPointerException` (`500`) if an API key's `createdBy` user was deleted (`ON DELETE SET NULL` in `V4:53`).
   - `GET /api/v1/audit-logs` (`AdminUserController.java:80-101`) allows `SECURITY_ANALYST` to read cross-tenant logs globally.
   - `AssetGraphService.deleteProjectSubgraph()` (`AssetGraphService.java:95-104`) `DETACH DELETE`s shared global `Vulnerability` / `Dependency` Neo4j nodes across projects.
   - `docker-compose.yml` exposes all ports on `0.0.0.0` and shares `sentinelx-net` across intentionally vulnerable `juice-shop`/`owasp-zap` and core datastores.
9. **Persistence / State Consistency Bugs:**
   - `SecurityScanService.java:378,624,651` forces `ScanEntity.status = "COMPLETED"` even when `exitCode != 0`, silently swallows MongoDB write failures, overwrites `vuln.setScan(scan)` (erasing historical assessment drilldowns after retests, mirrored by `bug.setTestExecution` in `QaAutomationService:237`), and lacks optimistic `@Version` locking on `AssessmentEntity`.

### P1 / P2 — High-Value Gaps (Phases 7–15)

- **QA Engine (`qa-engine/`):** Selenium is options-only (`0` WebDriver tests); Playwright only checks a single URL cleanly; REST Assured is read-only GET/HEAD/OPTIONS JSON-syntax only (no OpenAPI/JSON Schema validation); performance probe is 3 sequential GETs (no load engine); `QA-REG-01` does not compare against `parentAssessmentKey`; no `qa-engine` artifact/report exporter.
- **Frontend UI Stubs & Packaging:** `AssessmentsView` diff tab compares metadata strings only; `PlaygroundView` `Execute Scope-Guarded Probe` ignores test template & payload (runs `validateScope` only); `TargetsView` Step 5 is non-functional text; `ReportsIntegrationsView` scheduler/report-type dropdown are local UI-only & GitHub Action snippet invokes non-executing `/assessments`; `chart.js`/`d3`/`react-chartjs-2` dependencies sit unused (`TelemetryCharts.tsx` uses inline SVG/CSS).
- **Documentation & Repository Hygiene:** `documentation/03-system-architecture.md` links broken `ADR-002-polyglot-persistence.md`; `phase-6-report.md` cites outdated `22 suites / 16 risks` vs actual `28 / 22`; root lacks `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, issue/PR templates, and cross-platform `*.sh` developer scripts; `SECURITY.md` lacks vulnerability contact details; **59 changed/untracked Phase 6/8 files remain uncommitted on `main`**.

---

## 3. Detailed Phase 5.5 Implementation Plan (Next Milestone)

| Task # | Deliverable | Exact Files to Touch | Acceptance Criteria |
|---|---|---|---|
| **5.5.1** | Fix `FindingsView` QA bug-tab AI crash & Vitest test | `frontend/src/components/views/FindingsView.tsx`, `frontend/src/App.test.tsx` | Clicking `AI Fix Error` / `Ask AI Chat` on QA defects never reads `activeVuln`; tested with zero vulnerabilities. |
| **5.5.2** | Enforce real `PASSIVE` / `SAFE` / `STANDARD` scan profiles | `security-engine/.../app.py`, `orchestrator.py`, `semgrep_adapter.py`, `trivy_adapter.py`, `gitleaks_adapter.py`, `owasp_zap_adapter.py`, `api_security_adapter.py`, tests | `PASSIVE` runs zero crafted exploits/crawling; `WHITE_BOX` filters/scopes by profile; differential tests verify distinct profile outputs. |
| **5.5.3** | Harden worker auth, self-service verification, SSRF & ZAP wiring | `SecurityEngineClient.java`, `security-engine/app.py`, `scope_guard.py`, `owasp_zap_adapter.py`, `ProjectGovernanceService.java`, `TargetScopeService.java`, `.env.example`, `application.yml` | Signed/shared-secret auth required on `:8000`; external proof enforcement or strict `LOCAL_LAB` boundary on `/verify`; scheme+port+IP CIDR SSRF checks; `zap_base_url` validated & wired cleanly. |
| **5.5.4** | Fix Trivy SCA fallback transparency, scan status & historical integrity | `trivy_adapter.py`, `models.py`, `SecurityScanService.java`, `QaAutomationService.java`, `ScanEntity.java` | Fallback emits `fallback_used`, `fallback_reason`, `db_version`; failed scanners persist `FAILED`; Mongo errors logged/flagged; historical scans/bugs preserved via immutable link table or non-destructive association. |
| **5.5.5** | Eliminate auth/pool/tenant/monitoring bugs | `JwtTokenService.java`, `AuthProperties.java`, `AuthService.java`, `RedisStateService.java`, `JwtAuthenticationFilter.java`, `SecurityConfiguration.java`, `AdminUserController.java`, `AiAssistantService.java`, `AssetGraphService.java` | Non-dev profile fails startup on default secrets; Redis revocation fails safely & removes `allkeys-lru` hazard; null `createdBy` handled without 500; `@Transactional` removed from AI HTTP wait; Prometheus/DB health secured; tenant audit & Neo4j deletion scoped properly. |
| **5.5.6** | Subprocess isolation, Compose network separation & POSIX parity | `repo_ingestion.py`, `semgrep/trivy/gitleaks_adapter.py`, `docker-compose.yml`, `scripts/*.sh` | Scrubbed child env vars, strict git flags, `127.0.0.1` port bindings, separate `sentinelx-lab-net`, ZAP/Neo4j healthchecks, basic Linux/macOS run scripts. |
| **5.5.7** | GitHub Actions CI & OSS Governance Baseline | `.github/workflows/ci.yml`, `.github/ISSUE_TEMPLATE/*`, `.github/PULL_REQUEST_TEMPLATE.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`, `documentation/03-system-architecture.md` | Full CI matrix (Backend, QA Engine, Python Ruff+Pytest, Frontend Vitest+ESLint+Build, secret/dependency self-check) runs automatically on PR/push; clean docs parity. |
| **5.5.8** | Full Verification & `PHASE_5_5` Sign-Off Report | `documentation/PHASE_5_5_IMPLEMENTATION.md`, `documentation/PHASE_5_5_TEST_RESULTS.md`, `PROJECT_STATUS.md`, `docs/PROJECT_RISK_REGISTER.md` | All unit, integration (including live Spring <-> Python non-mocked integration test!), and headless Chrome E2E checks pass cleanly (`0` errors). |
