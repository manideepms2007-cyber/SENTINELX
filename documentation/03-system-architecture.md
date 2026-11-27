# 03. System Architecture

## Architectural Style
SentinelX starts as a **Modular Monolith** in Java 21 (`backend/`) paired with a **Python 3.12 FastAPI Execution & Intelligence Plane** (`security-engine/`, `ai-engine/`, `forensics-engine/`), a **Java Multi-Module QA Engine** (`qa-engine/`), and a **React SPA** (`frontend/`).

## Component Responsibilities
1. **Control Plane (`backend/`):**
   - `apigateway`: CORS policy, `X-Correlation-ID` propagation, request validation, structured error envelopes.
   - `authentication`: Stateless Spring Security + HS256 JWT, RBAC (`ADMINISTRATOR`, `SECURITY_ANALYST`, `QA_ENGINEER`, `VIEWER`), rotated refresh tokens (`refresh_tokens`), Redis access-token revocation, 5-attempt account lockout, and persistent audit trails (`audit_logs`).
   - `orchestration`: Project & asset registration, Admin-only target authorization/revocation, Redis allowlist caching (`sentinelx:cache:allowlist:{projectKey}`), fail-closed `TargetScopeService`, job dispatch, reporting.
2. **Python Worker Plane (`security-engine/`, `ai-engine/`, `forensics-engine/`):**
   - Enforces `AllowlistGuard` (anti-credential, anti-metadata/SSRF, exact host matching, dynamic Control Plane sync) before any scan adapter invokes external tools, plus `X-Correlation-ID` propagation.
   - Hosts AI scoring/classification models and SHA-256 chain-of-custody verification.
3. **Polyglot Data Layer (`docker-compose.yml` profiles):**
   - **PostgreSQL 17 (`core`):** Transactional system of record.
   - **Redis 7 (`core`):** Job state, caching, rate limits.
   - **MongoDB 7 (`docs`):** Raw scanner outputs and evidence metadata.
   - **Neo4j 5 (`graph`):** Application-asset-vulnerability dependency topology.
   - **Apache Kafka KRaft (`events`):** Real-time event bus (Phase 10).

See `documentation/adr/ADR-001-modular-monolith-and-tech-stack.md` for decision rationale.

