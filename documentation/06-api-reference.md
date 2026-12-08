# 06. API Reference

The Control Plane (`backend/`) exposes REST endpoints under `/api/v1` returning a uniform `ApiResponse<T>` envelope (`success`, `correlationId`, `data`, `errorCode`, `message`). Protected routes require either `Authorization: Bearer <jwt>` or a scoped `X-API-Key: sx_live_...` header.

---

## System & Platform Metadata

| Method | Path | Access | Description |
|---|---|---|---|
| `GET` | `/api/v1/system/status` | Public | Platform identity, `version`, `architecture`, `platformMode`, `strictAllowlistEnabled`, and JVM version |
| `GET` | `/api/v1/system/modules` | Public | Registered engine descriptors (`control-plane`, `qa-engine`, `security-engine`, `ai-engine`, `forensics-engine`) |
| `GET` | `/api/v1/system/roles` | Public | Canonical RBAC roles (`ADMINISTRATOR`, `SECURITY_ANALYST`, `QA_ENGINEER`, `VIEWER`) |
| `GET` | `/api/v1/system/testing-categories` | Public | Canonical QA and security testing categories |
| `GET` | `/api/v1/system/sandbox-policy` | Public | Non-root container isolation policies and Dockerfiles reported by worker |
| `GET` | `/api/v1/system/databases/health` | Authenticated | Live health probe across PostgreSQL, Redis, MongoDB, and Neo4j |

---

## Authentication & Administration

| Method | Path | Access | Description |
|---|---|---|---|
| `POST` | `/api/v1/auth/register` | Public | Register user account and provision personal workspace |
| `POST` | `/api/v1/auth/login` | Public | Authenticate with username/email + password; returns JWT access + refresh pair |
| `POST` | `/api/v1/auth/refresh` | Public | Rotate refresh token and issue fresh access token |
| `POST` | `/api/v1/auth/logout` | Authenticated | Revoke access JTI (Redis) and caller-owned refresh token |
| `GET` | `/api/v1/auth/me` | Authenticated | Return caller identity, roles, and active session details |
| `GET` | `/api/v1/admin/users` | `ADMINISTRATOR` | List platform users |
| `POST` | `/api/v1/admin/users` | `ADMINISTRATOR` | Provision user account with explicit role |
| `PATCH` | `/api/v1/admin/users/{userId}/status` | `ADMINISTRATOR` | Enable or lock user account |
| `PATCH` | `/api/v1/admin/users/{userId}/role` | `ADMINISTRATOR` | Update platform RBAC role |
| `GET` | `/api/v1/audit-logs` | `ADMINISTRATOR` | Inspect platform-wide security & scope audit logs |

---

## Organizations, API Keys & Runner Agents

| Method | Path | Access | Description |
|---|---|---|---|
| `GET` | `/api/v1/orgs` | Authenticated | List caller's organizations/workspaces |
| `POST` | `/api/v1/orgs` | Authenticated | Create a new organization workspace |
| `GET` | `/api/v1/orgs/{slug}` | Org Member | Get organization workspace details |
| `GET` | `/api/v1/orgs/{slug}/members` | Org Member | List organization members and roles |
| `POST` | `/api/v1/orgs/{slug}/members` | Org Owner/Admin | Invite or update organization member role |
| `GET` | `/api/v1/orgs/{slug}/api-keys` | Org Owner/Admin | List scoped CI/CD API key metadata |
| `POST` | `/api/v1/orgs/{slug}/api-keys` | Org Owner/Admin | Mint new `sx_live_*` SHA-256 scoped key (returns plaintext once) |
| `POST` | `/api/v1/orgs/{slug}/api-keys/{keyId}/revoke` | Org Owner/Admin | Revoke an active API key |
| `GET` | `/api/v1/orgs/{slug}/agents` | Org Member | List self-hosted runner agents & active slots |
| `POST` | `/api/v1/orgs/{slug}/agents/register` | Org Owner/Admin/Dev | Register runner agent (`sx_agent_*` token returned once) |
| `POST` | `/api/v1/orgs/{slug}/agents/{agentKey}/rotate-token` | Org Owner/Admin | Rotate credential & invalidate prior token immediately |
| `POST` | `/api/v1/orgs/{slug}/agents/{agentKey}/revoke` | Org Owner/Admin | Revoke a runner agent token |
| `POST` | `/api/v1/agents/{agentKey}/heartbeat` | `X-SentinelX-Agent-Token` | Record runner agent heartbeat and active status |
| `POST` | `/api/v1/agents/{agentKey}/jobs/poll` | `X-SentinelX-Agent-Token` | Atomically claim next org-scoped queued job with short-lived leaseToken |
| `POST` | `/api/v1/agents/{agentKey}/jobs/{jobKey}/result` | `X-SentinelX-Agent-Token` | Submit sandbox checks & inline evidence artifacts for leased job |

---

## Projects, Targets, Scope & Discovery

| Method | Path | Description |
|---|---|---|
| `GET` / `POST` | `/api/v1/projects`, `/api/v1/orgs/{slug}/projects` | List or create tenant-scoped projects |
| `GET` | `/api/v1/projects/{projectKey}` | Retrieve project summary and asset count |
| `GET` / `POST` | `/api/v1/projects/{projectKey}/assets` | List or onboard Web/API/Repository/Host targets (fails closed on SSRF/metadata) |
| `POST` | `/api/v1/projects/{projectKey}/assets/{assetId}/verification-challenge` | Request challenge token (`HTTP_WELL_KNOWN`, `DNS_TXT`, `GITHUB_APP`, `AGENT_TOKEN`, `LOCAL_LAB`) |
| `POST` | `/api/v1/projects/{projectKey}/assets/{assetId}/verify` | Verify live ownership proof and authorize target |
| `POST` | `/api/v1/projects/{projectKey}/assets/{assetId}/authorize` | Platform Admin manual allowlist approval |
| `POST` | `/api/v1/projects/{projectKey}/assets/{assetId}/revoke` | Revoke target authorization and evict from Redis allowlist |
| `GET` | `/api/v1/projects/{projectKey}/allowlist` | Retrieve active authorized allowlist entries for project |
| `POST` | `/api/v1/projects/{projectKey}/scope/validate`, `/api/v1/scope/validate` | Verify candidate target URL against tenant scope guard |
| `POST` | `/api/v1/projects/{projectKey}/discover-preview` | Run scope-validated auto-discovery preview against loopback/submitted target |
| `POST` | `/api/v1/projects/{projectKey}/assets/{assetId}/discover` | Run auto-discovery on an already-authorized target asset |

---

## Assessments, QA Execution, Security Scans & AI Copilot

| Method | Path | Description |
|---|---|---|
| `GET` / `POST` | `/api/v1/projects/{projectKey}/assessments` | List or launch assessment (`BLACK_BOX`, `WHITE_BOX`, `FULL`) |
| `GET` | `/api/v1/assessments/{assessmentKey}` | Fetch assessment status and telemetry summary |
| `POST` | `/api/v1/assessments/{assessmentKey}/retest` | Trigger child `RETEST` linked to `parentAssessmentKey` |
| `POST` | `/api/v1/assessments/{assessmentKey}/execute-qa` | Execute Playwright/Selenium multi-step journeys, OpenAPI schema & safe mutation checks |
| `GET` | `/api/v1/assessments/{assessmentKey}/qa-results` | Fetch executed QA checks, metrics, defects, and collected evidence index |
| `POST` | `/api/v1/assessments/{assessmentKey}/jobs` | Queue an isolated sandbox or self-hosted agent job (`202 Accepted`) |
| `GET` | `/api/v1/projects/{projectKey}/jobs` | List queued, leased, running, and completed execution jobs |
| `GET` | `/api/v1/jobs/{jobKey}` | Fetch execution job status, sandbox policy, attempts, and telemetry |
| `POST` | `/api/v1/jobs/{jobKey}/cancel` | Cancel an active queued/leased/running execution job |
| `GET` | `/api/v1/assessments/{assessmentKey}/artifacts` | List all collected evidence artifacts (`PNG`, `ZIP`, `HAR`, `JSON`, `LOG`) |
| `GET` | `/api/v1/assessments/{assessmentKey}/artifacts/{artifactId}/download` | Authenticated download stream for a specific QA evidence artifact |
| `GET` | `/api/v1/assessments/{assessmentKey}/screenshots/{fileName}` | Download PNG failure/UI screenshot evidence |
| `GET` | `/api/v1/assessments/{assessmentKey}/traces/{fileName}` | Download Playwright `.zip` execution trace archive |
| `GET` | `/api/v1/projects/{projectKey}/bugs` | List persisted QA defect reports |
| `PATCH` | `/api/v1/projects/{projectKey}/bugs/{bugId}/status` | Update defect triage status (`OPEN`, `IN_PROGRESS`, `VERIFIED`, `CLOSED`) |
| `POST` | `/api/v1/assessments/{assessmentKey}/execute-security` | Execute white-box SAST/SCA/Secret scans via worker |
| `POST` | `/api/v1/assessments/{assessmentKey}/execute-dast` | Execute black-box DAST & API security probes (`PASSIVE` / `SAFE` / `STANDARD`) |
| `GET` | `/api/v1/assessments/{assessmentKey}/security-results` | Inspect persisted scan runs and security findings |
| `GET` | `/api/v1/projects/{projectKey}/scans` | List project scan runs |
| `GET` | `/api/v1/projects/{projectKey}/vulnerabilities` | List deduplicated project security findings |
| `PATCH` | `/api/v1/projects/{projectKey}/vulnerabilities/{vulnerabilityId}/status` | Update finding workflow state |
| `GET` | `/api/v1/scans/{scanId}/raw-evidence` | Fetch raw scanner output archive from MongoDB |
| `POST` | `/api/v1/projects/{projectKey}/ai/threats` | Analyze cross-engine threat chains for project findings |
| `POST` | `/api/v1/projects/{projectKey}/ai/fix-code` | Generate exact-line remediation patch for code/finding |
| `POST` | `/api/v1/projects/{projectKey}/ai/optimize-code` | Analyze code complexity and generate performance refactors |
| `POST` | `/api/v1/projects/{projectKey}/ai/chat` | Conversational security & debugging assistant scoped to project |

---

## Python Worker Internal Endpoints (`security-engine` on `:8000`)

Mutation and analysis worker routes require `X-SentinelX-Worker-Token` header verification against `SENTINELX_WORKER_SHARED_TOKEN`:
- `GET /health`, `GET /api/v1/engines`, `GET /api/v1/sandbox/policy`, `POST /api/v1/sandbox/execute`
- `POST /api/v1/discover/target`, `POST /api/v1/scope/validate`
- `POST /api/v1/scans/whitebox`, `POST /api/v1/scans/blackbox`, `POST /api/v1/aspm/correlate`
- `GET /api/v1/ai/providers`, `POST /api/v1/ai/threats`, `POST /api/v1/ai/fix-code`, `POST /api/v1/ai/optimize-code`, `POST /api/v1/ai/chat`, `POST /api/v1/ai/root-cause`, `POST /api/v1/ai/generate-tests`
