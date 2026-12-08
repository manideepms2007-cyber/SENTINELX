# 03. System Architecture

## Architectural Style
SentinelX starts as a **Multi-Tenant Modular Monolith** in Java 21 (`backend/`) paired with a **Python 3.12 FastAPI Execution & Intelligence Plane** (`security-engine/`, `ai-engine/`, `forensics-engine/`), a **Java Multi-Module QA Engine** (`qa-engine/`), and a **Developer SaaS React SPA** (`frontend/`).

## Component Responsibilities
1. **Multi-Tenant Control Plane (`backend/`):**
   - `apigateway`: CORS policy, `X-Correlation-ID` propagation, request validation, standardized JSON error envelopes (`UNAUTHORIZED`, `ACCESS_DENIED`, `SCOPE_VIOLATION`, `CONFLICT`, etc.).
   - `authentication`: Stateless Spring Security authenticating **Bearer HS256 JWTs** (with Redis revocation + refresh token rotation + 5-attempt lockout), **Scoped CI/CD `X-API-Key` credentials** (`sx_live_*` SHA-256 hashed keys restricted to `ROLE_API_KEY` + organization/project + `READ`/`SCOPE_WRITE`/`ASSESS_RUN` scopes), and **Self-Hosted Runner Tokens (`X-SentinelX-Agent-Token`)** with SHA-256 verification and single-use scoped `leaseToken` authorization; `TenantAccessService`, `OrganizationService`, `ApiKeyService`, `AuditService`.
   - `orchestration`: Tenant-isolated `ProjectGovernanceService`, DNS-rebinding & CGNAT/ULA-hardened `TargetScopeService`, `ExecutionManagerService` (org concurrency quotas, async/container job queues, retry & timeout watchdogs), `EvidenceCollectorService` (SHA-256 verified PNG/ZIP/HAR/JSON artifact indexing & streaming), and `AssessmentService` orchestrating `BLACK_BOX`, `WHITE_BOX`, `FULL`, and `RETEST` executions across all 10 testing categories.
2. **Python Worker Plane & Self-Hosted Agent (`security-engine/`, `ai-engine/`, `forensics-engine/`):**
   - Enforces `AllowlistGuard` (anti-credential, anti-metadata/CGNAT/ULA/DNS-rebinding SSRF guard) before external tool adapters (`ZAP`, `Semgrep`, `Trivy`, `Nmap`, `Gitleaks`), executes bounded ephemeral container sandboxes via `container_sandbox.execute_in_ephemeral_sandbox` (`--user 10001:10001`, `--cap-drop ALL`, `--read-only`, forced teardown), and runs `sentinelx_security.agent_runner` for distributed polling execution.
   - Hosts ASPM reachability/KEV correlation, evidence-grounded RCA, OpenAPI/Playwright test synthesis, and the free-cost-first multi-provider AI router.
3. **Java QA Automation Engine (`qa-engine/`):**
   - Multi-module Playwright + Selenium WebDriver + REST Assured engine featuring self-healing UI locators, multi-step user journeys with `.zip` trace + `.har` + console/network log capture, recursive OpenAPI 3.x / Swagger 2.0 JSON Schema contract validation, and safe boundary/mutation testing (`ApiMutationEngine`).
4. **Polyglot Data Layer (`docker-compose.yml` profiles):**
   - **PostgreSQL 17 (`core`):** Transactional system of record (Flyway migrations `V1`–`V10` managing users, roles, organizations, members, API keys, runner agents, execution jobs, QA evidence artifacts, assessments, scans, vulnerabilities, ASPM scores, RCA reports, generated test specs, and audit logs).
   - **Redis 7 (`core`):** Allowlist cache, JWT revocation blacklist, active assessment/scan/job hashes.
   - **MongoDB 7 (`docs`):** Raw scanner payloads and evidence metadata.
   - **Neo4j 5 (`graph`):** Application-asset-dependency-vulnerability knowledge graph.
   - **Apache Kafka KRaft (`events`):** Optional asynchronous event streaming profile.

See [ADR-001](adr/ADR-001-modular-monolith-and-tech-stack.md), [ADR-002](adr/ADR-002-code-quality-and-static-analysis.md), and [ADR-003](adr/ADR-003-multi-tenant-developer-platform.md) for architectural decision records.
