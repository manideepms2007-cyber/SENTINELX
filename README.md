# SENTINELX

> **Open-Source AI-Powered Unified QA, Application Security Testing, and Testing Intelligence Platform**

SENTINELX brings together automated software quality assurance, browser and API testing, application security testing (SAST, SCA, secret scanning, and black-box DAST), target auto-discovery, AI-assisted remediation, and CI/CD integration inside one unified developer workflow.

---

## Core Capabilities

- **Multi-Tenant Developer Control Plane (`backend/`):** Spring Boot 3.5 modular monolith (Java 21) managing organizations/workspaces, dual-layer RBAC (`OWNER`, `ADMIN`, `DEVELOPER`, `VIEWER` + platform roles), application onboarding, target ownership verification (`HTTP_WELL_KNOWN`, `DNS_TXT`, `GITHUB_APP`, `AGENT_TOKEN`, `LOCAL_LAB`, or admin approval), scoped CI/CD API keys (`sx_live_*`), and unified assessment orchestration.
- **Unified QA Automation Engine (`qa-engine/`):** Multi-module Java engine powered by Playwright (including `.zip` trace capture), Selenium WebDriver, and REST Assured with OpenAPI/JSON Schema contract assertions, accessibility audits, p95 latency probes, failure screenshots, and baseline diffing.
- **Security & Discovery Worker Plane (`security-engine/`):** Python 3.12 FastAPI service coordinating:
  - **White-box SAST, SCA & Secret Scanning:** Semgrep, Trivy (including lockfile analysis), and Gitleaks under strict `PASSIVE` / `SAFE` / `STANDARD` profiles.
  - **Black-box DAST & API Security:** Built-in HTTP/TLS/CORS/CSRF/XSS/BOLA/BFLA/JWT/GraphQL/Rate-Limit probes and optional OWASP ZAP daemon integration.
  - **Target Auto-Discovery & Container Sandbox Isolation:** Live HTTP/OpenAPI/form/auth fingerprinting and hardened non-root execution policies (`10001:10001`, `--cap-drop ALL`, `--read-only`, `--network none`).
- **AI Intelligence Engine (`ai-engine/`):** Threat correlation, interactive security chatbot, exact-line multi-language diff remediation, and complexity optimization.
- **Forensics Integrity (`forensics-engine/`):** SHA-256 file hashing and integrity verification helpers for captured artifacts.
- **Developer Workbench UI (`frontend/`):** React 19, TypeScript, and Tailwind CSS dashboard covering Target Onboarding, Assessment Center, Live Monitor (with trace/screenshot inspection), Test Library, Findings Workbench, AI Security Copilot, Reports, and Integrations.
- **Polyglot Persistence (`docker-compose.yml`):** Profile-gated PostgreSQL 17, Redis 7, MongoDB 7, Neo4j 5, optional Apache Kafka KRaft, OWASP Juice Shop / ZAP test labs, and Prometheus + Grafana observability.

---

## Repository Structure

| Directory | Responsibility | Stack |
|---|---|---|
| `backend/` | Control Plane APIs, Auth/RBAC, Scope Guard, Orchestration | Java 21, Spring Boot 3.5, Maven |
| `qa-engine/` | Browser UI, API Contract, Accessibility, Performance & Regression | Java 21, Playwright, Selenium, REST Assured |
| `security-engine/` | Target Discovery, SAST, SCA, Secrets, DAST & API Security | Python 3.12, FastAPI, Semgrep, Trivy, Gitleaks, ZAP |
| `ai-engine/` | Threat Correlation, Security Copilot, Code Fix & Optimizer | Python 3.12 |
| `forensics-engine/` | SHA-256 Custody & Artifact Integrity Utilities | Python 3.12 |
| `frontend/` | Multi-Tenant Developer Dashboard & Live Monitor | React 19, TypeScript, Vite, Tailwind CSS |
| `database/` | Schemas, Initialization Scripts & Backup/Restore Helpers | PostgreSQL, Redis, MongoDB, Neo4j |
| `infrastructure/` | Hardened Non-Root Dockerfiles & Checkstyle Quality Rules | Docker, Checkstyle |
| `monitoring/` | Prometheus Scrape Configuration & Grafana Provisioning | Prometheus, Grafana |
| `documentation/` | Architecture, Configuration, API, Docker & Testing Guides | Markdown |

---

## Quick Start

### Prerequisites
- Eclipse Temurin **Java 21 LTS** and **Apache Maven 3.9+**
- **Python 3.12+** and [`uv`](https://docs.astral.sh/uv/)
- **Node.js 22+** (or 24 LTS) with `npm`
- **Docker Desktop** / Docker Engine with Docker Compose v2

### 1. Configure Environment & Dependencies

```powershell
Copy-Item .env.example .env
uv sync --python 3.12
npm.cmd --prefix frontend install
```

*(On Linux/macOS, replace `Copy-Item` with `cp .env.example .env` and use `npm` instead of `npm.cmd`.)*

### 2. Start Polyglot Infrastructure

Start the core, document, and graph databases (append `lab` or `monitoring` profiles as needed):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\dev-up.ps1 -Profiles core,docs,graph
powershell -ExecutionPolicy Bypass -File .\database\init-all.ps1
```

On Linux/macOS:

```bash
./scripts/dev-up.sh core docs graph
```

### 3. Launch Services Locally

Start the Python Worker (`:8000`), Spring Boot Control Plane (`:8080`), and Vite Dashboard (`:5173`):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run-security-engine.ps1
powershell -ExecutionPolicy Bypass -File .\scripts\run-backend.ps1
npm.cmd --prefix frontend run dev
```

Access:
- **Web Dashboard:** `http://127.0.0.1:5173`
- **Control Plane API:** `http://localhost:8080` (`/actuator/health`, `/api/v1/system/status`)
- **Python Worker API:** `http://127.0.0.1:8000` (`/health`, `/api/v1/engines`, `/api/v1/sandbox/policy`)

---

## Documentation Index

| Document | Description |
|---|---|
| [Project Overview](documentation/01-project-overview.md) | Vision, modular engines, and safety mandate |
| [Software Requirements Specification](documentation/02-software-requirements-specification.md) | Functional and non-functional platform requirements |
| [System Architecture](documentation/03-system-architecture.md) | Control Plane, Worker Plane, QA Engine, and Polyglot Storage design |
| [Database Architecture](documentation/04-database-architecture.md) | Relational, document, cache, and graph data models |
| [Configuration Guide](documentation/05-configuration-guide.md) | Environment variables, scan profiles, auth, and worker configuration |
| [API Reference](documentation/06-api-reference.md) | Control Plane and Worker REST endpoint catalog |
| [Docker Deployment Guide](documentation/07-docker-deployment.md) | Profile-gated Compose stack and non-root production Dockerfiles |
| [Testing Guide](documentation/08-testing-guide.md) | Unit, static analysis, and live polyglot integration test commands |
| [Troubleshooting Guide](documentation/09-troubleshooting.md) | Common Windows/Linux port, sandbox, and runtime resolutions |
| [Installation Guide](documentation/11-installation-guide.md) | Verified local setup walkthrough |
| [Architecture Decision Records](documentation/adr/ADR-001-modular-monolith-and-tech-stack.md) | Technical trade-offs and design decisions |

---

## Security & Responsible Use

All active probing and automated scans are strictly gated behind tenant isolation, target ownership verification, SSRF/cloud-metadata IP blocking (`TargetScopeService` + `AllowlistGuard`), and audit logging.

Review [SECURITY.md](SECURITY.md) before configuring targets or reporting vulnerabilities.

---

## Contributing & License

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md).

Licensed under the terms in [LICENSE](LICENSE).
