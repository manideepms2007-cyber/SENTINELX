# 08. Testing Guide

Every component in SENTINELX maintains isolated unit suites, static analysis gates, and opt-in live polyglot database integration tests.

---

## 1. Java Control Plane (`backend/`)

Run Checkstyle (`infrastructure/quality/checkstyle.xml`) and unit tests:

```powershell
mvn -f backend/pom.xml checkstyle:check test
```

Run live PostgreSQL, Redis, MongoDB, and Neo4j integration tests (`AuthSecurityIntegrationTest`, `MultiTenantSaasIntegrationTest`, `QaEngineIntegrationTest`, `ExecutionManagerAndAgentIntegrationTest`, `WhiteBoxScanIntegrationTest`, `BlackBoxDastIntegrationTest`, `IsolationDiscoveryAndAgentIntegrationTest`, `AiCopilotIntegrationTest`, `PolyglotDatabaseIntegrationTest`):

1. Ensure `.env` exists and Docker profiles `core,docs,graph` are healthy (with `.env` loaded into your shell if using custom ports).
2. Enable `SENTINELX_DB_INTEGRATION`:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
. .\scripts\load-env.ps1
$env:SENTINELX_DB_INTEGRATION = "true"
mvn -f backend/pom.xml checkstyle:check test
```

*(Note: Running `qa-engine` installation first is only needed if `qa-engine` sources changed locally: `mvn -B -f qa-engine/pom.xml install -DskipTests`.)*

---

## 2. Java QA Engine (`qa-engine/`)

Run Checkstyle and all QA module tests (UI/Accessibility, API Contract/Performance, Multi-Step Coordinator):

```powershell
mvn -f qa-engine/pom.xml checkstyle:check test
```

---

## 3. Python Security, AI & Forensics Engines

Sync dependencies once with `uv sync --python 3.12`. Use `python -m` on Windows so Smart App Control does not block unsigned `.venv\Scripts\*.exe` wrappers.

**Linting (Ruff):**

```powershell
uv run --no-sync python -m ruff check security-engine ai-engine forensics-engine
```

**Unit & HTTP Integration Tests (no external DBs required):**

```powershell
uv run --no-sync python -m pytest security-engine/tests ai-engine/tests forensics-engine/tests --ignore=security-engine/tests/test_polyglot_db_integration.py -v
```

**Full Suite Including Live Polyglot DB Checks:**

```powershell
$env:SENTINELX_DB_INTEGRATION = "true"
uv run --no-sync python -m pytest security-engine/tests ai-engine/tests forensics-engine/tests -v
```

---

## 4. Frontend Dashboard (`frontend/`)

```powershell
npm.cmd --prefix frontend test
npm.cmd --prefix frontend run lint
npm.cmd --prefix frontend run build
```

---

## 5. GitHub Actions CI Parity

`.github/workflows/ci.yml` executes all four component matrices automatically on push and pull request (`python-engines` including Ruff, Pytest, and Gitleaks self-scan, `frontend-dashboard`, `backend-control-plane`, and `qa-engine-modules`).
