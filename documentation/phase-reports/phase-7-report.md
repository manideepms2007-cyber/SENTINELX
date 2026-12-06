# Phase 7 Completion Report — Container Execution Isolation, Multi-Step QA & Self-Hosted Runner

**Project:** SENTINELX  
**Phase:** Phase 7 — Container Execution Isolation, Multi-Step QA & Self-Hosted Runner (`PHASE_7_ISOLATION_QA_AGENTS`)  
**Status:** Completed  

## Deliverables Implemented

- **Hardened Worker, Backend & Frontend Dockerfiles + Ephemeral Sandbox Policy (`infrastructure/docker/` & `security-engine/`):**
  - Created non-root container definitions: `infrastructure/docker/security-worker.Dockerfile` (UID `10001:10001` Python 3.12 worker image with `/health` healthcheck and zero Docker socket access), `infrastructure/docker/backend.Dockerfile` (multi-stage Maven JDK 21 -> non-root JRE 21 `10001:10001` with `/actuator/health`), and `infrastructure/docker/frontend.Dockerfile` (multi-stage Node 22 build served by `nginxinc/nginx-unprivileged:1.27-alpine`).
  - Added `security-engine/src/sentinelx_security/scanners/container_sandbox.py` (`SandboxPolicy`, `sandbox_policy_for_scan`, `build_container_run_args`, `build_host_preexec_limits`) enforcing `--user 10001:10001`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`, `--read-only`, `--tmpfs /tmp:rw,noexec,nosuid`, `--pids-limit`, `--cpus`, `--memory`, `--network=none` for white-box scans, blocking any Docker socket mount, and wiring POSIX `rlimit` `preexec_fn` isolation into `semgrep_adapter.py`, `trivy_adapter.py`, and `gitleaks_adapter.py`.
  - Added `GET /api/v1/sandbox/policy`, attached `sandbox_policy` metadata to `/api/v1/scans/whitebox` and `/api/v1/scans/blackbox`, and activated `network-security` (`status="ACTIVE"`, `target_phase=7`) in `/api/v1/engines`.

- **Zero-Config Scoped Target Auto-Discovery & Stack Detection (`security-engine/` + `backend/`):**
  - Implemented `security-engine/src/sentinelx_security/discovery.py` (`discover_target_stack`) and `POST /api/v1/discover/target` (behind `X-SentinelX-Worker-Token` + `AllowlistGuard` + `ProxyHandler({})`) to detect web/API stacks (Express, Next.js, FastAPI, Spring Boot, React, Angular, OpenAPI/Swagger, GraphQL), HTML forms/login gates, same-origin routes, and recommended testing engines—while explicitly reporting `limitations` when targets are unreachable or lack HTTPS.
  - Added Control Plane endpoints `POST /api/v1/projects/{projectKey}/discover-preview`, `POST /api/v1/projects/{projectKey}/assets/{assetId}/discover`, and `GET /api/v1/system/sandbox-policy` (`TargetScopeService`-enforced).

- **Multi-Step Playwright Journeys, `.zip` Tracing, Selenium `WebDriver` & OpenAPI/Mutating API Contracts (`qa-engine/`):**
  - Added `UiJourneyStep` (`NAVIGATE`, `FILL`, `CLICK`, `WAIT_SELECTOR`, `SUBMIT`, `ASSERT_TEXT`), extended `UiDriverConfig` and `UiProbeResult` (`tracePath`), enabled Chromium/Edge/Firefox/WebKit dispatch plus Playwright `.zip` tracing (`Tracing.StartOptions`/`StopOptions`) in `PlaywrightUiRunner`.
  - Implemented `SeleniumWebDriverRunner` executing Chrome/Edge `WebDriver` step journeys (`NAVIGATE`, `FILL`, `CLICK`, `SUBMIT`, `ASSERT_TEXT`), screenshot capture, DOM accessibility audits, and graceful unavailable-driver fallback.
  - Added `ApiSchemaSpec` and `RestAssuredApiRunner.probeWithContract` (`GET`/`HEAD`/`OPTIONS`/`POST`/`PUT`/`PATCH`/`DELETE` strictly under `TargetScopeGuard` with JSON required-field/type/enum validation) plus `discoverAndValidateOpenApi`.
  - Updated `QaAssessmentCoordinator` (`QaCategoryRunSpec`, `QaExecutedCheck`) to emit `QA-UI-JOURNEY-01`, `QA-API-CONTRACT-01`, trace paths, and genuine baseline regression deltas (`newRegressions`, `stillFailing`, `fixed`) against `parentCheckStatuses`.

- **Flyway `V8`, Self-Hosted Runner Agents & Frontend Discovery/Trace UI (`database/`, `backend/`, `frontend/`):**
  - Added Flyway `V8__phase7_agent_and_qa_extensions.sql` (`test_executions.trace_path` and `runner_agents`).
  - Implemented `RunnerAgentEntity`, `RunnerAgentRepository`, `RunnerDtos`, `RunnerAgentService`, and `RunnerAgentController` (`GET /api/v1/orgs/{slug}/agents`, `POST /api/v1/orgs/{slug}/agents/register` minting one-time SHA-256 `sx_agent_*` tokens, `POST /api/v1/orgs/{slug}/agents/{agentKey}/revoke`, and `POST /api/v1/agents/{agentKey}/heartbeat` authenticated via `X-SentinelX-Agent-Token`).
  - Enhanced `OwnershipProofVerifier` `AGENT_TOKEN` checks to require a registered, non-revoked runner agent belonging to the asset's organization.
  - Added `GET /api/v1/assessments/{assessmentKey}/traces/{fileName}` (`application/zip`) in `QaAutomationController` & `QaAutomationService`.
  - Updated `frontend/` (`client.ts`, `TargetsView.tsx`, `AssessmentsView.tsx`, `MonitorView.tsx`, `OverviewView.tsx`, `App.test.tsx`) with Step 5 target stack probing, Asset **Auto-Discover Stack**, **Self-Hosted Runner Agents** registration/token banner/revocation, **Hardened Container Isolation Policy** panel, and Playwright **Trace (.zip)** artifact downloads.
