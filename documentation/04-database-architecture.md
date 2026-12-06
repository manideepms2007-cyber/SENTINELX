# 04. Database Architecture — SENTINELX

## Polyglot Persistence Strategy
SentinelX assigns each workload to the storage model best suited to its access patterns and consistency guarantees while keeping RAM usage controlled via Docker Compose profiles (`core`, `docs`, `graph`):

| Engine | Compose Profile | Memory Cap | Primary Responsibility |
|---|---|---|---|
| **PostgreSQL 17** | `core` | `512m` | ACID transactional system of record (17 relational tables across Flyway `V1`–`V8`, audit trails, runner agents) |
| **Redis 7** | `core` | `128m` | Sub-millisecond caching, JWT blacklist, assessment/scan state hashes, asynchronous job status (`allkeys-lru` + AOF) |
| **MongoDB 7** | `docs` | `384m` | Schema-validated raw scanner payloads (`ZAP`, `Semgrep`, `Trivy`, `Gitleaks`, `Nmap`, `REST Assured`), assessment documents, TTL logs |
| **Neo4j 5 Community** | `graph` | `640m` | Multi-hop relationship graph linking Applications, Assets, Dependencies, Vulnerabilities, and Security Events |

---

## 1. PostgreSQL Relational Model (Flyway `V1`–`V8`)
Migrations reside in [backend/src/main/resources/db/migration/](../backend/src/main/resources/db/migration/) and are validated strictly at startup via Hibernate `ddl-auto: validate`:
- **Identity & Auth (`V1`, `V3`):** `roles`, `users`, `refresh_tokens`, `audit_logs`
- **Multi-Tenant Organizations, API Keys & Runner Agents (`V4`, `V8`):** `organizations` (`slug`, `name`, `plan_tier`, `owner_id`), `organization_members` (`organization_id`, `user_id`, `org_role` in `OWNER`/`ADMIN`/`DEVELOPER`/`VIEWER`), `api_keys` (SHA-256 `key_hash`, `key_prefix`, `scopes`, optional `project_id`, `revoked_at`, `expires_at`), `runner_agents` (`V8`: SHA-256 `token_hash`, `token_prefix`, `agent_key`, `hostname`, `capabilities`, `status`, `last_heartbeat_at`, `revoked_at`)
- **Projects & App Onboarding (`V1`, `V4`):** `projects` (scoped via `organization_id`), `assets` (`chk_assets_auth_requires_ref` enforces `is_authorized => length(authorization_ref) > 0`; `V4` adds `repository_url`, `verification_method`, `verification_token`, `verified_at`, `agent_id`)
- **Unified Assessments (`V4`, `V7`):** `assessments` (`assessment_key`, `mode` in `BLACK_BOX`/`WHITE_BOX`/`FULL`, `categories_json` JSONB, `status`, `trigger_source`, self-referential `parent_assessment_id` for retests, `summary_json` JSONB, `V7` `@Version` optimistic locking)
- **Security Assessment & QA Automation (`V1`–`V8`):** `scans` (`assessment_id` link), `vulnerabilities` (composite uniqueness `(asset_id, fingerprint)`, CVSS `0.0-10.0`; `V5` adds `scanner_name`, `rule_id`, `file_path`, `line_number`, `package_purl`, `fixed_version`, `code_snippet`; `V6` adds `endpoint_url`, `http_method`, `evidence`), `security_events` (JSONB + GIN), `test_cases`, `test_executions` (`assessment_id` link + `V8` `trace_path`), `bug_reports`

---

## 2. MongoDB Collections & Schema Validators (`database/mongodb/init-collections.js`)
All four collections enforce `validationLevel: "strict"` and `validationAction: "error"`:
- `scanner_outputs`: Unique `(scan_id, scanner)`, 64-character hex `payload_sha256` regex validation.
- `security_assessment_documents`: Unique `assessment_id`, status enum (`DRAFT`, `IN_REVIEW`, `APPROVED`, `ARCHIVED`).
- `application_logs`: 30-day (`2592000s`) TTL index on `timestamp`, indexed by `(service, level, timestamp DESC)` and `correlation_id`.
- `scan_metadata`: Unique `scan_id`, non-negative `duration_ms`.

---

## 3. Neo4j Security Knowledge Graph (`database/neo4j/init-constraints.cypher`)
- **Nodes & Uniqueness Constraints:** `:Application(projectKey)`, `:Asset(assetKey)`, `:Vulnerability(fingerprint)`, `:Dependency(purl)`, `:SecurityEvent(eventId)`
- **Relationships:** `EXPOSES`, `HAS_VULNERABILITY`, `USES_DEPENDENCY`, `AFFECTED_BY`, `EMITTED_EVENT`, `TARGETS_VULNERABILITY`

---

## 4. Redis Keyspace (`database/redis/keyspace-policy.yaml`)
- `sentinelx:cache:allowlist:{projectKey}` (`300s` TTL)
- `sentinelx:jwt:revoked:{jti}` (remaining JWT lifetime TTL)
- `sentinelx:assessment:state:{assessmentKey}` (`86400s` TTL Hash)
- `sentinelx:scan:state:{scanId}` (`3600s` TTL Hash)
- `sentinelx:job:status:{jobId}` (`86400s` TTL Hash)

---

## 5. Backup & Recovery (`database/backups/`)
- Automated backup runner: [backup-databases.ps1](../database/backups/backup-databases.ps1) (`pg_dump -Fc`, `mongodump --archive --gzip`, Redis `SAVE` RDB snapshot, Neo4j Cypher snapshot).
- PostgreSQL restore script: [restore-postgres.ps1](../database/backups/restore-postgres.ps1).

---

## 6. Windows & Local Environment Notes
- **Python PostgreSQL Driver:** Python connectivity uses **`pg8000`** (pure Python DB-API 2.0) rather than `psycopg-binary` because Windows 11 Application Control blocks unsigned native `.pyd`/`libpq.dll` binaries inside user virtual environments.
- **PostgreSQL 17 Timezone Normalization:** Windows JVMs on Indian Standard Time default to legacy zone name `Asia/Calcutta`, which PostgreSQL 17 rejects on JDBC startup (`invalid value for parameter "TimeZone"`). `SentinelXApplication` enforces `TimeZone.setDefault(TimeZone.getTimeZone("UTC"))` before bootstrapping Spring, paired with `hibernate.jdbc.time_zone: UTC` and `-Duser.timezone=UTC` in Surefire.
- **Redis IPv4 & Timeout Resilience:** Spring Boot configures `connect-timeout: 5s` and `timeout: 10s`, with `-Djava.net.preferIPv4Stack=true` in test runners for reliable local Docker port-proxy handshakes.
- **Port Isolation:** All host port bindings (`POSTGRES_PORT`, `REDIS_PORT`, `MONGO_PORT`, `NEO4J_HTTP_PORT`, `NEO4J_BOLT_PORT`, `KAFKA_PORT`) are parameterized via `.env` so SentinelX can run alongside other local Docker stacks without port collisions.
