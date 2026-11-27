# PostgreSQL Schema & Migrations (`database/postgres`)

PostgreSQL 16 serves as SentinelX's transactional system of record for 11 relational tables:
`roles`, `users`, `projects`, `assets`, `scans`, `vulnerabilities`, `test_cases`, `test_executions`, `bug_reports`, `security_events`, and `audit_logs`.

## Flyway Migrations
Canonical migrations live in [backend/src/main/resources/db/migration/](../../backend/src/main/resources/db/migration/):
- `V1__init_sentinelx_schema.sql`: Core DDL, foreign keys, `CHECK` constraints (including `chk_assets_auth_requires_ref` requiring an authorization reference whenever `is_authorized = TRUE`), composite B-tree indexes, and JSONB GIN index.
- `V2__seed_reference_roles.sql`: Idempotent seed for the 4 canonical RBAC roles.

## Verification Query Script
Inspect tables, indexes, and constraints manually via:
```powershell
Get-Content .\database\postgres\01-schema-verification.sql | docker exec -i sentinelx-postgres psql -U sentinelx_app -d sentinelx
```

