# Changelog

All notable changes to SENTINELX are documented in this file.
Format loosely follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased] - Phase 7: Container Execution Isolation, Multi-Step QA & Self-Hosted Runner

### Added
- **Hardened Container Dockerfiles & Sandbox Policy:** Added non-root `infrastructure/docker/security-worker.Dockerfile`, `infrastructure/docker/backend.Dockerfile`, and `infrastructure/docker/frontend.Dockerfile`; implemented `container_sandbox.py` (`SandboxPolicy`, `build_container_run_args`, POSIX `build_host_preexec_limits`), `GET /api/v1/sandbox/policy`, and `GET /api/v1/system/sandbox-policy`, and wired `rlimit` `preexec_fn` into `semgrep_adapter.py`, `trivy_adapter.py`, and `gitleaks_adapter.py`.
- **Scoped Target Auto-Discovery (`security-engine` + `backend` + `frontend`):** Added `discovery.py` + `POST /api/v1/discover/target` (bypassing ambient system proxies cleanly via `urllib.request.ProxyHandler({})`) and Control Plane endpoints `POST /api/v1/projects/{key}/discover-preview` & `POST /api/v1/projects/{key}/assets/{id}/discover` behind `TargetScopeService` + `AllowlistGuard`.
- **Multi-Step Playwright Tracing, Selenium WebDriver & OpenAPI Contract Engine (`qa-engine` + `backend`):** Added `UiJourneyStep`, Playwright `.zip` tracing (`Tracing` + `GET /api/v1/assessments/{key}/traces/{fileName}`), Firefox/WebKit support, `SeleniumWebDriverRunner` with graceful fallback, `ApiSchemaSpec` mutating (`POST`/`PUT`/`PATCH`/`DELETE`) & OpenAPI schema validation in `RestAssuredApiRunner`, and baseline comparison deltas in `QaAssessmentCoordinator` (`QA-REG-01`).
- **Self-Hosted Runner Agents & Flyway `V8` (`backend` + `database` + `frontend`):** Added `V8__phase7_agent_and_qa_extensions.sql` (`runner_agents` table + `test_executions.trace_path`), `RunnerAgentEntity`/`Service`/`Controller` (`register`, `list`, `revoke`, and `X-SentinelX-Agent-Token` `heartbeat`), org-scoped `AGENT_TOKEN` validation in `OwnershipProofVerifier`, and UI views in `TargetsView.tsx` & `MonitorView.tsx`.

## [0.2.0-alpha] - Phase 5.5: Platform Stabilization, Security Hardening & CI/CD

### Fixed
- **Frontend (`FindingsView`):** Fixed null-dereference runtime crash when clicking `AI Fix Error` or `Ask AI Chat` while viewing the `QA Defects` tab (`handleGenerateBugAiFix` + shared `renderInlineAiFixCard`).
- **Backend (`ProjectGovernanceService` / `OwnershipProofVerifier`):** Closed token-echo bypass in self-service target verification; enforced live SSRF-safe `HTTP_WELL_KNOWN`, `DNS_TXT`, `GITHUB_APP`, and bound `AGENT_TOKEN` external ownership proofs while keeping `LOCAL_LAB` restricted strictly to loopback targets.
- **Backend (`AiAssistantService`):** Eliminated PostgreSQL transaction/Hikari connection pinning during blocking AI worker HTTP calls by separating short read-only `TransactionTemplate` snapshots from outbound HTTP dispatch.
- **Backend (`JwtAuthenticationFilter`, `AuthService`, `RedisStateService`):** Returned clean `401` instead of `500` NPE on orphaned API keys (`createdBy == null`), debounced `lastUsedAt` writes, synchronized bootstrap admin check, prevented cross-user refresh-token revocation in `logout`, and added in-memory fallback + configurable fail-closed mode for Redis JWT revocations.
- **Backend (`SecurityScanService`, `AssetGraphService`, `AssessmentEntity`):** Reflected non-zero scanner exit codes as `FAILED`, logged MongoDB evidence persistence failures cleanly, added JPA `@Version` optimistic locking on `assessments` (Flyway `V7`), and preserved shared Neo4j `Vulnerability`/`Dependency` nodes during project subgraph deletion.
- **Security Engine (`owasp_zap_adapter`, `api_security_adapter`, `semgrep_adapter`, `trivy_adapter`, `gitleaks_adapter`):** Enforced real behavioral differences across `PASSIVE`, `SAFE`, and `STANDARD` scan profiles, scrubbed secrets from scanner subprocess environments (`safe_subprocess_env`), added `package-lock.json` / `uv.lock` support and explicit `fallback_used` / `advisory_db_version` telemetry, and blocked SSRF on user-supplied `zap_base_url`.

### Added
- **Worker Auth & Fail-Closed Production Checks:** Added constant-time `X-SentinelX-Worker-Token` authentication across FastAPI worker mutation endpoints, `AllowlistGuard` origin (`scheme`, `host`, `port`) and obfuscated-IP enforcement, and `ProductionSecurityValidator` startup validation failing fast if default dev secrets remain in staging/production.
- **DevOps, CI/CD & OSS Hygiene:** Added GitHub Actions CI (`.github/workflows/ci.yml`), issue/PR templates, `.gitattributes`, `CODE_OF_CONDUCT.md`, cross-platform `scripts/dev-up.sh` and `scripts/dev-down.sh`, localhost port binding, `sentinelx-lab-net` isolation, Redis `noeviction`, and hardened OWASP ZAP host allowlist in `docker-compose.yml`.

## [0.1.0-alpha] - Phases 0–6 & Phase 8 AI Copilot Foundation
- Multi-tenant Spring Boot Control Plane (`organizations`, workspace RBAC, HS256 JWT + `sx_live_*` API keys, Flyway `V1`–`V6`).
- Polyglot persistence (`PostgreSQL 17`, `Redis 7`, `MongoDB 7`, `Neo4j 5`).
- Java QA Automation Engine (`qa-engine`: Playwright, Selenium, REST Assured).
- Python Security Worker (`Semgrep`, `Trivy`, `Gitleaks`, `OWASP ZAP`, `API Security`) and AI Copilot endpoints (`threats`, `fix-code`, `optimize-code`, `chat`).
- React 19 + TypeScript Dashboard UI with live Chrome E2E verification.
