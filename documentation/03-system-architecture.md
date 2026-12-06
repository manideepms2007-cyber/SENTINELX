# 03. System Architecture

## Architectural Style
SentinelX starts as a **Multi-Tenant Modular Monolith** in Java 21 (`backend/`) paired with a **Python 3.12 FastAPI Execution & Intelligence Plane** (`security-engine/`, `ai-engine/`, `forensics-engine/`), a **Java Multi-Module QA Engine** (`qa-engine/`), and a **Developer SaaS React SPA** (`frontend/`).

## Component Responsibilities
1. **Multi-Tenant Control Plane (`backend/`):**
   - `apigateway`: CORS policy, `X-Correlation-ID` propagation, request validation, standardized JSON error envelopes (`UNAUTHORIZED`, `ACCESS_DENIED`, `SCOPE_VIOLATION`, `CONFLICT`, etc.).
   - `authentication`: Stateless Spring Security authenticating both **Bearer HS256 JWTs** (with Redis revocation + refresh token rotation + 5-attempt lockout) and **Scoped CI/CD `X-API-Key` credentials** (`sx_live_*` SHA-256 hashed keys restricted to `ROLE_API_KEY` + organization/project + `READ`/`SCOPE_WRITE`/`ASSESS_RUN` scopes); `TenantAccessService`, `OrganizationService`, `ApiKeyService`, `AuditService`.
   - `orchestration`: Tenant-isolated `ProjectGovernanceService` (workspace-scoped projects, Black-box URL + White-box GitHub repo onboarding, self-service ownership verification challenges, Admin override approvals, Redis allowlist cache), fail-closed `TargetScopeService`, and `AssessmentService` orchestrating `BLACK_BOX`, `WHITE_BOX`, `FULL`, and `RETEST` executions across all 10 testing categories (`RedisStateService` job cache `sentinelx:assessment:state:{key}`).
2. **Python Worker Plane (`security-engine/`, `ai-engine/`, `forensics-engine/`):**
   - Enforces `AllowlistGuard` (anti-credential, anti-metadata/SSRF, exact host matching, dynamic Control Plane sync) before any scan adapter invokes external tools (`ZAP`, `Semgrep`, `Trivy`, `Nmap`, `Gitleaks`), plus `X-Correlation-ID` propagation.
   - Hosts AI scoring/classification/remediation models and SHA-256 chain-of-custody verification.
3. **Java QA Automation Engine (`qa-engine/`):**
   - Multi-module Playwright / Selenium / REST Assured engine producing test execution records, failure screenshots, performance timings, and accessibility audits mapped back to `assessments` and `bug_reports`.
4. **Polyglot Data Layer (`docker-compose.yml` profiles):**
   - **PostgreSQL 17 (`core`):** Transactional system of record (Flyway migrations managing users, roles, organizations, organization members, API keys, projects, assets, runner agents, assessments, scans, vulnerabilities, test executions, bug reports, and audit logs).
   - **Redis 7 (`core`):** Allowlist cache, JWT revocation blacklist, active assessment/scan/job hashes.
   - **MongoDB 7 (`docs`):** Raw scanner payloads and evidence metadata.
   - **Neo4j 5 (`graph`):** Application-asset-dependency-vulnerability knowledge graph.
   - **Apache Kafka KRaft (`events`):** Optional asynchronous event streaming profile.

See [ADR-001](adr/ADR-001-modular-monolith-and-tech-stack.md), [ADR-002](adr/ADR-002-code-quality-and-static-analysis.md), and [ADR-003](adr/ADR-003-multi-tenant-developer-platform.md) for architectural decision records.
