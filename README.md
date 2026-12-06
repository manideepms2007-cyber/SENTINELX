# SENTINELX
### Multi-Tenant AI-Powered Developer QA & Cybersecurity Testing Platform

SentinelX is an integrated Software Quality Assurance and Cybersecurity Testing Platform that lets developers and engineering teams connect web apps, REST APIs, GitHub repositories, or self-hosted staging targets, verify target ownership, run unified Black-box and White-box assessments across 10 testing categories, and receive actionable defect, vulnerability, and AI remediation insights from a unified SaaS control plane.

> [!IMPORTANT]
> **Authorized Security Testing Only:** All automated scans and QA probes within SentinelX strictly enforce target allowlists and explicit authorization records. Never point SentinelX against systems you do not own or hold written permission to test. See [SECURITY.md](SECURITY.md).

---

## Architecture Overview

SentinelX launches as a **modular monolith** backed by a specialized **Python FastAPI execution & intelligence plane** to keep resource usage efficient (~16 GB RAM dev laptops) while maintaining strict domain boundaries for future service extraction:

```text
[ React + Tailwind + D3.js / Chart.js Dashboard ]
                       │ REST / SSE
                       ▼
[ Java 21 Spring Boot Control Plane (backend/) ]  ──► PostgreSQL | Redis | Neo4j
          │                           ▲
    Job Dispatch (Kafka in Ph 10)     │ Structured Telemetry & Reports
          ▼                           │
[ Python 3.12 FastAPI Worker Plane ]  │    [ Java QA Automation Engine (qa-engine/) ]
  ├── security-engine/ (ZAP, Semgrep, Trivy, Nmap) ──► MongoDB (Raw Evidence)
  ├── ai-engine/       (Classification, Risk Scoring, Evaluation)
  └── forensics-engine/(SHA-256 Chain-of-Custody)
```

---

## Repository Structure

| Directory | Responsibility | Primary Stack |
|---|---|---|
| `backend/` | Control plane modular monolith (`api-gateway`, `authentication`, `orchestration`) | Java 21, Spring Boot 3.5, Maven |
| `qa-engine/` | Reusable UI, API, and Regression QA framework (`ui-testing`, `api-testing`, `regression-testing`) | Java 21, Selenium, Playwright, REST Assured, TestNG/JUnit |
| `security-engine/` | Authorized vulnerability, API security, and network assessment adapters + FastAPI worker | Python 3.12, FastAPI, Pydantic, ZAP/Trivy/Semgrep/Nmap |
| `ai-engine/` | Vulnerability classification, risk prediction, and baseline-benchmarked model evaluation | Python 3.12, Scikit-learn, XGBoost, PyTorch |
| `forensics-engine/` | SHA-256 evidence hashing, metadata capture, and chain-of-custody verification | Python 3.12 |
| `frontend/` | Operational SOC & QA web dashboard | React 19, TypeScript, Vite, Tailwind CSS, D3.js, Chart.js |
| `database/` | Migrations, schemas, indexes, and backup playbooks (PostgreSQL, MongoDB, Neo4j, Redis) | SQL, Cypher, JS, YAML |
| `monitoring/` | Metrics scrape targets and observability dashboards | Prometheus, Grafana |
| `infrastructure/` | Containerfiles, Kubernetes manifests, Terraform IaC, Jenkins/GitHub CI/CD | Docker, K8s, Terraform, YAML |
| `test-data/` | Target allowlists, test fixtures, and documented ML datasets | JSON, YAML, CSV |
| `documentation/` | SRS, architecture diagrams, ADRs, test plans, phase reports | Markdown |
| `reports/` | Generated QA and security output artifacts (gitignored) | JSON, CSV, PDF |
| `scripts/` | Environment validation and profile-based Compose lifecycle scripts | PowerShell |

---

## Quick Start (Phase 7 Baseline — Container Isolation, Multi-Step QA, Discovery & Runner Agents Operational)

### Prerequisites
- **Java:** Eclipse Temurin JDK 21 LTS (`JAVA_HOME` configured)
- **Build Tools:** Apache Maven 3.9+, Python 3.12 + `uv`, Node.js 24+ / `npm.cmd`
- **Containers:** Docker Desktop / Docker Engine with Docker Compose v2+

### Verify Environment & Start Polyglot Databases
```powershell
# Windows PowerShell:
powershell -ExecutionPolicy Bypass -File .\scripts\check-env.ps1
Copy-Item .env.example .env   # Customize ports/passwords locally if needed (never commit .env)
powershell -ExecutionPolicy Bypass -File .\scripts\dev-up.ps1 -Profiles core,docs,graph
powershell -ExecutionPolicy Bypass -File .\database\init-all.ps1
```
Linux / macOS / CI hosts can start or stop services with `./scripts/dev-up.sh core,docs,graph` and `./scripts/dev-down.sh`.
*(Note: `dev-up.ps1` / `dev-up.sh` auto-create `.env` from `.env.example` if missing, verify Docker availability, bind published ports strictly to `127.0.0.1`, isolate lab containers on `sentinelx-lab-net`, and customize ports cleanly via `.env`.)*

### Run Services Locally (Multi-Tenant Control Plane + Authenticated Worker)
1. **Backend Control Plane (`http://localhost:8080`):**
   *(Loads `.env` automatically so Spring Boot connects to custom `.env` ports such as `5433`, `6380`, `7688`, authenticates worker calls with `X-SentinelX-Worker-Token`, and applies Flyway migrations `V1`–`V8`.)*
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\run-backend.ps1
   ```
   - Public Status & Catalog: `/actuator/health`, `/api/v1/system/status`, `/api/v1/system/sandbox-policy`, `/api/v1/system/testing-categories`, `/api/v1/system/databases/health`
   - Auth Endpoints: `/api/v1/auth/register` *(auto-provisions isolated personal Workspace Org; first instance user bootstraps `ADMINISTRATOR`)*, `/api/v1/auth/login`, `/api/v1/auth/refresh`, `/api/v1/auth/logout`, `/api/v1/auth/me`
   - Organizations, Scoped CI/CD API Keys & Runner Agents: `/api/v1/orgs/**`, `/api/v1/orgs/{slug}/members`, `/api/v1/orgs/{slug}/api-keys` (`X-API-Key: sx_live_*`), `/api/v1/orgs/{slug}/agents/register|revoke`, `/api/v1/agents/{agentKey}/heartbeat` (`X-SentinelX-Agent-Token: sx_agent_*`)
   - Tenant Governance, Target Auto-Discovery, Verification & Assessments: `/api/v1/projects/**`, `/api/v1/projects/{key}/discover-preview`, `/api/v1/projects/{key}/assets/{id}/discover|verification-challenge|verify|authorize|revoke`, `/api/v1/projects/{key}/assessments`, `/api/v1/assessments/{key}/retest`
   - Phase 4/7 QA Execution, Screenshots, `.zip` Traces & Defects: `/api/v1/assessments/{key}/execute-qa`, `/api/v1/assessments/{key}/qa-results`, `/api/v1/assessments/{key}/screenshots/{fileName}`, `/api/v1/assessments/{key}/traces/{fileName}`, `/api/v1/projects/{key}/bugs`, `/api/v1/projects/{key}/bugs/{id}/status`
   - Phase 5 White-Box SAST, SCA & Secret Scanning: `/api/v1/assessments/{key}/execute-security`, `/api/v1/assessments/{key}/security-results`, `/api/v1/projects/{key}/scans`, `/api/v1/projects/{key}/vulnerabilities`, `/api/v1/projects/{key}/vulnerabilities/{id}/status`, `/api/v1/scans/{scanId}/raw-evidence`
   - Phase 6 Black-Box DAST & API Security Testing: `/api/v1/assessments/{key}/execute-dast`, `POST http://127.0.0.1:8000/api/v1/scans/blackbox` (`OWASP_ZAP`, `API_SECURITY`)
   - OpenAPI / Swagger UI: `http://localhost:8080/swagger-ui/index.html`

2. **Python Worker Service (`http://127.0.0.1:8000`):**
   *(Uses `python -m uvicorn` to avoid Smart App Control blocks on `.exe` shims and automatically falls back to signed `py -3.12` if `os error 4551` occurs.)*
   ```powershell
   uv sync --python 3.12
   powershell -ExecutionPolicy Bypass -File .\scripts\run-security-engine.ps1
   ```
   Direct command equivalent:
   ```powershell
   uv run --no-sync --directory security-engine python -m uvicorn sentinelx_security.app:app --host 127.0.0.1 --port 8000
   ```
   - Health: `http://127.0.0.1:8000/health`
   - Engine Inventory: `http://127.0.0.1:8000/api/v1/engines`
   - White-Box Scan Worker: `POST http://127.0.0.1:8000/api/v1/scans/whitebox`
   - Black-Box DAST & API Worker: `POST http://127.0.0.1:8000/api/v1/scans/blackbox`

3. **Frontend Dashboard (`http://localhost:5173`):**
   *(Use `npm.cmd` in Windows PowerShell when `.ps1` script execution is restricted.)*
   ```powershell
   npm.cmd --prefix frontend install
   npm.cmd --prefix frontend run dev
   ```

4. **Database Backups & Schema Architecture:**
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\database\backups\backup-databases.ps1 -Target all
   ```
   See [documentation/04-database-architecture.md](documentation/04-database-architecture.md) for the full 4-engine schema, constraints, validators, and recovery playbooks, and [AGENTS.md](AGENTS.md) for Windows runtime recovery rules.

5. **Run All Automated Tests, Linters & Static Checks:**
   ```powershell
   mvn test checkstyle:check                          # Builds reactor (qa-engine + backend)
   mvn -f qa-engine/pom.xml test checkstyle:check install -DskipTests=false
   mvn -f backend/pom.xml test checkstyle:check
   uv run --no-sync python -m pytest -v
   uv run --no-sync python -m ruff check .
   npm.cmd --prefix frontend test
   npm.cmd --prefix frontend run lint
   npm.cmd --prefix frontend run build
   ```
   *(Set `$env:SENTINELX_DB_INTEGRATION = "true"` after loading `.env` to execute live PostgreSQL/MongoDB/Neo4j/Redis integration tests across both Java and Python suites. If Smart App Control blocks `.venv\Scripts\python.exe`, run `py -3.12 -m ...` or `& (uv python find 3.12 --no-python-downloads) -m ...` with `$env:PYTHONPATH = "security-engine\src;ai-engine\src;forensics-engine\src;.venv\Lib\site-packages"`.)*

---

## Security Policy, Governance & License
- **Capability Inventory & Roadmap:** See [PROJECT_STATUS.md](PROJECT_STATUS.md), [ROADMAP.md](ROADMAP.md), and [CHANGELOG.md](CHANGELOG.md).
- **Security Policy:** See [SECURITY.md](SECURITY.md) — strict target allowlisting is mandatory.
- **Contributing & Community:** See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- **License:** Licensed under the **MIT License** — see [LICENSE](LICENSE).

