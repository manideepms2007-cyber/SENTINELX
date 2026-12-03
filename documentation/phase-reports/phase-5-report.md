# Phase 5 Completion Report — White-Box SAST, SCA & Secret Scanning

**Project:** SENTINELX  
**Phase:** Phase 5 — White-Box SAST, SCA & Secret Scanning (`PHASE_5_SAST_SCA_SCANNING`)  
**Status:** Completed  

## Deliverables Implemented

- **Python Security Engine White-Box Pipeline (`security-engine/`):**
  - Added fail-closed repository ingestion (`sentinelx_security/repo_ingestion.py`) enforcing HTTP/HTTPS-only schemes, anti-credential/metadata/SSRF validation via `AllowlistGuard`, `--depth 1` cloning with dumb-HTTP fallback and read-only Windows `.git` cleanup, and bounded local path sandboxing (`allowed_local_root`).
  - Implemented normalized SAST, SCA, Secret, and Configuration adapters (`sentinelx_security/scanners/`):
    - `semgrep_adapter.py`: Invokes `semgrep` CLI when present or runs Python AST (`eval`/`exec`/`pickle`/`yaml.load`/`subprocess shell=True`/formatted SQL/`hashlib`) + JS/Java/Dockerfile/YAML/Spring configuration static checks.
    - `trivy_adapter.py`: Invokes `trivy` CLI when present or parses `requirements.txt`, `pyproject.toml`, `package.json`, and `pom.xml` (including Maven `<properties>` interpolation) to generate clean PURL SBOM components and match CVE advisories.
    - `gitleaks_adapter.py`: Invokes `gitleaks` CLI when present or detects high-confidence AWS/GitHub/Stripe/Slack/PEM keys (including committed `.env` files while skipping `.env.example`) with mandatory `redact_secret` masking prior to persistence.
    - `models.py`: Deduplicates normalized findings by `fingerprint` inside `ScannerExecutionResult.finalized()` so scanner counts and PostgreSQL upserts stay strictly 1-to-1.
  - Added `POST /api/v1/scans/whitebox` in `sentinelx_security/app.py` and updated `/api/v1/engines` (`vulnerability-scanner` `ACTIVE`), covered by `security-engine/tests/test_whitebox_scanners.py` (including real local HTTP git cloning).

- **Polyglot Schemas & Control Plane Orchestration (`database/` & `backend/`):**
  - Added Flyway `V5__phase5_sast_sca_metadata.sql` extending `vulnerabilities` with `scanner_name`, `rule_id`, `file_path`, `line_number`, `package_purl`, `fixed_version`, and `code_snippet`.
  - Updated `database/mongodb/init-collections.js` (`GITLEAKS` added to `scanner_outputs` and `scan_metadata` strict `$jsonSchema` enums) and added `ScanMetadataDocument` / `ScanMetadataMongoRepository`.
  - Added `UpstreamServiceException`, `SecurityScanDtos`, `SecurityEngineClient` (`HTTP/1.1` with `X-Correlation-ID` propagation), `SecurityScanService` (short `TransactionTemplate` transactions, scope verification, PostgreSQL fingerprint deduplication, MongoDB raw payload + `scan_metadata` persistence, Neo4j `AssetGraphService` dependency & vulnerability linking, Redis state caching, and audit logging), and `SecurityScanController`:
    - `POST /api/v1/assessments/{assessmentKey}/execute-security`
    - `GET /api/v1/assessments/{assessmentKey}/security-results`
    - `GET /api/v1/projects/{projectKey}/scans`
    - `GET /api/v1/projects/{projectKey}/vulnerabilities`
    - `PATCH /api/v1/projects/{projectKey}/vulnerabilities/{vulnerabilityId}/status`
    - `GET /api/v1/scans/{scanId}/raw-evidence`
  - Updated `application.yml` (`current-phase: PHASE_5_SAST_SCA_SCANNING`) and `PlatformStatusController` (`security-engine` `ACTIVE`), plus `SecurityEngineClientUnitTest` and `Phase5WhiteBoxScanIntegrationTest`.
  - Hardened offline-target QA execution (`RestAssuredApiRunner` & `PlaywrightUiRunner` catching checked `ConnectException` sneaky-throws from Groovy/RestAssured with regression coverage in `Phase4ApiAndPerfRunnerTest`, `QaAutomationService` exception guard transitioning failed QA runs cleanly out of `RUNNING` to `FAILED`, and `MonitorView.tsx` failure alert banner) and updated `documentation/04-database-architecture.md` to Flyway `V1–V5`.

- **Frontend Developer Security & QA Workbench (`frontend/`):**
  - Extended `frontend/src/api/client.ts` and `GovernanceWorkspace.tsx` with Phase 5 `scans`, `vulnerabilities`, `raw-evidence`, and triage APIs.
  - Updated `OverviewView.tsx`, `TargetsView.tsx`, `AssessmentsView.tsx`, `MonitorView.tsx` (`White-Box SAST, SCA & Secret Scans` table + inline MongoDB Raw Evidence viewer + QA failure banner), `FindingsView.tsx` (dual `QA Defects` / `Security Vulnerabilities` tabs, PURL/file/line/fix metadata, and triage workflow), and `App.test.tsx`.
  - Bound Vite dev server to `127.0.0.1:5173` in `vite.config.ts` (so both `http://localhost:5173/` and `http://127.0.0.1:5173/` connect without Windows IPv6 fallback stalls), removed external Google Fonts CDN links from `index.html`, and hardened workspace/project state isolation (`GovernanceWorkspace.tsx`, `AppShell.tsx`, `PlaygroundView.tsx`, `LogsSettingsView.tsx`).

## Final Verification Results

| Check / Suite | Command | Result |
|---|---|---|
| QA Engine Checkstyle, Tests & Install | `mvn -f qa-engine/pom.xml -o checkstyle:check test install -B` | Passed (`0` Checkstyle violations; `ui-testing`: 2, `api-testing`: 6, `regression-testing`: 5; `13` passed, `0` failed, `0` skipped) |
| Backend Checkstyle & DB Integration Suite | `mvn -f backend/pom.xml -o checkstyle:check test -B` (`SENTINELX_DB_INTEGRATION=true`) | Passed (`0` Checkstyle violations; `26` passed, `0` failed, `0` skipped across unit, MockMvc, Flyway `V5`, and polyglot DB tests) |
| Frontend Unit Tests, Lint & Build | `npm.cmd --prefix frontend test && npm.cmd --prefix frontend run lint && npm.cmd --prefix frontend run build` | Passed (Vitest: `2` passed; ESLint: `0` errors; Vite build succeeded) |
| Python Static Analysis | `uv run --no-sync python -m ruff check .` | Passed (`All checks passed!`) |
| Python Unit, HTTP Git Clone & Polyglot Suite | `uv run --no-sync python -m pytest -v` (`SENTINELX_DB_INTEGRATION=true`) | Passed (`11 passed in 6.35s`, `0` skipped) |
| Live 12-Step & 14-Step Chrome E2E (`:5173` -> `:8080` -> `:8000`) | Playwright Headless Chrome (`http://localhost:5173/` & `http://127.0.0.1:5173/`) + live HTTP git repo | Passed (`CONSOLE_ERRORS=0`, `PAGE_ERRORS=0`, `HTTP_ERRORS=0`; verified Phase 4 `FULL`/`BLACK_BOX`/offline-target QA + screenshot loading, `REPOSITORY` auto-fill & `WHITE_BOX`/Retest, SAST/SCA/Gitleaks + MongoDB Raw Evidence switching, `Test Library` suite building, `Findings` triage, `Attack Playground` 200/403 & project switch sync, all 14 navigation views, API key create/revoke, and workspace isolation) |
