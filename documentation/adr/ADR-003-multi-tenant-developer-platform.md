# ADR-003: Multi-Tenant Developer Testing SaaS Architecture

- **Status:** Accepted
- **Date:** 2026-11-28

## Context
SentinelX evolved to support independent developer and engineering team onboarding with isolated organizations/workspaces, self-service web apps, APIs, GitHub repositories, and self-hosted agents, target ownership verification, scoped CI/CD API keys, and unified QA + cybersecurity assessments across 10 testing categories.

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
- **Positive:** Clean multi-tenant SaaS boundary established underneath the QA and Security execution engines, ensuring every test execution, scan, vulnerability, bug report, and retest naturally inherits tenant isolation.
- **Backward Compatibility:** `projects.organization_id` and `scans`/`test_executions.assessment_id` remain nullable at the schema level so legacy fixture tests continue functioning cleanly while API-created projects bind strictly to organizations.
