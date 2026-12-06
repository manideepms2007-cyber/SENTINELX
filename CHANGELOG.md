# Changelog

All notable changes to **SENTINELX** are documented in this file.

## [Unreleased]
- **Hardened Container Sandbox Execution (`security-engine/` + `infrastructure/docker/` + `backend/` + `frontend/`):**
  - Added non-root `UID 10001:10001` Dockerfiles (`security-worker.Dockerfile`, `backend.Dockerfile`, `frontend.Dockerfile`).
  - Added `container_sandbox.py` (`SandboxPolicy` with `--cap-drop ALL`, `--read-only`, `--network none`, `--pids-limit 128`, POSIX `rlimit` bounds), `GET /api/v1/sandbox/policy`, and Control Plane proxy `/api/v1/system/sandbox-policy`.
- **Zero-Config Target Auto-Discovery (`security-engine/` + `backend/` + `frontend/`):**
  - Added `discovery.py` (`POST /api/v1/discover/target`) for scope-guarded HTTP HTML, OpenAPI/Swagger, form/auth detection, and stack fingerprinting.
  - Added `ProjectController` endpoints `POST /api/v1/projects/{key}/discover-preview` and `POST /api/v1/projects/{key}/assets/{id}/discover` with Target Discovery preview & auto-populate workflow in `TargetsView.tsx`.
- **Multi-Step QA Flows, Playwright Tracing, Selenium & OpenAPI Validation (`qa-engine/` + `backend/`):**
  - Added `SeleniumWebDriverRunner`, Playwright `.zip` tracing (`GET /api/v1/assessments/{key}/traces/{fileName}`), mutating HTTP contract assertions (`ApiSchemaSpec`, OpenAPI path discovery), and parent-baseline delta regression reporting.
- **Self-Hosted Runner Agents (`backend/` + `database/` + `frontend/`):**
  - Added `runner_agents` and `test_executions.trace_path` schema extensions, `RunnerAgentController` (`register`, `list`, `revoke`, `heartbeat`), `AGENT_TOKEN` ownership verification, and runner management panels in `TargetsView.tsx`.

## [0.2.0-alpha]
- **Security Hardening & Reliability:**
  - Enforced constant-time `X-SentinelX-Worker-Token` authentication across worker endpoints, `AllowlistGuard` origin (`scheme`, `host`, `port`) and obfuscated/metadata IP checks, SSRF-safe target ownership proof checks, and fail-closed startup configuration validation (`ProductionSecurityValidator`).
  - Fixed `FindingsView.tsx` QA defect AI fix null handling and extracted short read-only DB transactions before blocking HTTP AI calls in `AiAssistantService`.
- **Scan Profiles & Advisory Metadata:**
  - Enforced `PASSIVE` / `SAFE` / `STANDARD` behavioral separation across white-box and black-box scanners, child environment sanitization, `package-lock.json`/`uv.lock` parsing, and `fallback_used` / `advisory_db_version` telemetry.
- **CI/CD & Open-Source Hygiene:**
  - Added GitHub Actions CI matrix (`.github/workflows/ci.yml`), issue/PR templates, `.gitattributes`, `CODE_OF_CONDUCT.md`, cross-platform shell scripts (`scripts/dev-up.sh`, `scripts/dev-down.sh`), localhost Compose bindings, Redis `noeviction`, and isolated `sentinelx-lab-net`.

## [0.1.0-alpha]
- Multi-tenant Spring Boot Control Plane (`organizations`, workspace RBAC, HS256 JWT + `sx_live_*` API keys, Flyway PostgreSQL schema).
- Polyglot persistence across PostgreSQL 17, Redis 7, MongoDB 7, and Neo4j 5.
- Java QA Automation Engine (`qa-engine`: Playwright, Selenium, REST Assured).
- Python Security Worker (`Semgrep`, `Trivy`, `Gitleaks`, `OWASP ZAP`, `API Security`) and AI Security Copilot (`threats`, `fix-code`, `optimize-code`, `chat`).
- React 19 + TypeScript Developer Workbench UI.
