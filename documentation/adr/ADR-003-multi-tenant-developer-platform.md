# ADR-003: Multi-Tenant Developer Testing SaaS Architecture

- **Status:** Accepted (Phase 3.5)
- **Date:** 2026-11-28

## Context
SentinelX originally targeted single-operator security testing against lab applications (Phases 0–3). To fulfill the platform's full vision, developers and engineering teams must be able to sign up independently, manage isolated organizations/workspaces, onboard their own web apps, APIs, GitHub repositories, and self-hosted agents, verify target ownership, mint scoped CI/CD API keys, and launch unified QA + cybersecurity assessments across 10 testing categories.

## Decision
1. **Personal & Team Workspaces (`organizations`, `organization_members`):**
   - Self-service registration preserves platform `VIEWER` role for 2nd+ accounts (keeping `/api/v1/admin/**` restricted to platform `ADMINISTRATOR`) while automatically provisioning an isolated personal `OrganizationEntity` where the developer holds `org_role = OWNER`.
   - Two-layer RBAC: Platform role guards instance-wide administration; Organization role (`OWNER`, `ADMIN`, `DEVELOPER`, `VIEWER`) guards tenant resources (`TenantAccessService`).
2. **Self-Service Target Ownership Verification (`verification_method`, `verification_token`):**
   - Developers onboard applications as unauthorized (`is_authorized = false`) and confirm ownership via cryptographic challenge tokens (`HTTP_WELL_KNOWN`, `DNS_TXT`, `GITHUB_APP`, `AGENT_TOKEN`, or loopback-only `LOCAL_LAB`) rather than relaxing allowlist or SSRF protections.
   - Platform `ADMINISTRATOR` retain manual `authorize`/`revoke` break-glass governance controls.
3. **Scoped CI/CD API Keys (`api_keys`, `X-API-Key`):**
   - Keys use opaque `sx_live_*` format, store only SHA-256 digests (`key_hash`), receive `ROLE_API_KEY` (never inheriting global `ROLE_ADMINISTRATOR`), and bind to a single organization, optional single project, and explicit scopes (`READ`, `SCOPE_WRITE`, `ASSESS_RUN`).
4. **Unified Assessments (`assessments` + 10 Canonical Categories):**
   - Single `AssessmentEntity` model coordinates `BLACK_BOX`, `WHITE_BOX`, `FULL`, and `RETEST` runs (`parent_assessment_id`), bridging `qa-engine` executions and `security-engine` scans across all 10 categories.

## Consequences
- **Positive:** Clean multi-tenant SaaS boundary established **before** implementing QA (`Phase 4`) and Security (`Phases 5–7`) execution engines, ensuring every test execution, scan, vulnerability, bug report, and retest naturally inherits tenant isolation.
- **Backward Compatibility:** `projects.organization_id` and `scans`/`test_executions.assessment_id` remain nullable at the schema level so legacy Phase 2/3 integration tests continue functioning unchanged while API-created projects bind strictly to organizations.
