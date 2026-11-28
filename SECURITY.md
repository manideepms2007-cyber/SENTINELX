# SentinelX Security & Responsible Testing Policy

## Multi-Tenant Ownership Verification & Authorized Targets Only
SentinelX operates as a self-service developer QA and cybersecurity testing platform spanning functional browser testing, API validation, network inspection, static analysis, and automated DAST assessment modules.

**Mandatory Safety & Authorization Invariants:**
1. Every target URL, API endpoint, host, or repository MUST belong to a tenant workspace (`organizations`) and project (`projects`), and MUST be verified or explicitly authorized prior to any QA probe or security scan (`assets.is_authorized = true` backed by `chk_assets_auth_requires_ref`).
2. Target authorization is granted ONLY through verifiable ownership proofs or platform governance:
   - **Self-Service Verification (`HTTP_WELL_KNOWN`, `DNS_TXT`, `GITHUB_APP`, `AGENT_TOKEN`):** Verified cryptographic challenge token (`sentinelx-verify-*`) bound to the developer's target application or repository.
   - **Local Development Loopback (`LOCAL_LAB`):** Restricted strictly to loopback targets (`localhost`, `127.0.0.1`, `::1`) running isolated labs or developer staging builds on the host.
   - **Administrative Override (`ADMIN_APPROVAL`):** Explicit `ADMINISTRATOR` authorization reference (`authorize`/`revoke`).
3. **SSRF, Metadata & Scope Hardening:**
   - Cloud metadata IPs (`169.254.169.254`, `100.100.100.200`, `169.254.*`, `metadata.google.internal`, `metadata.azure.internal`), embedded URI credentials, malformed schemes, wrong ports, and subdomain spoofing attempts are blocked fail-closed (`403 SCOPE_VIOLATION`) at both Control Plane (`TargetScopeService`) and Python Worker Plane (`AllowlistGuard`).
   - CI/CD API keys (`X-API-Key: sx_live_*`) are SHA-256 hashed at rest, assigned `ROLE_API_KEY` (never inheriting platform `ROLE_ADMINISTRATOR`), and restricted strictly to their assigned organization, optional single project, and explicit scopes (`READ`, `SCOPE_WRITE`, `ASSESS_RUN`).
4. SentinelX MUST NOT:
   - Scan third-party external websites without verified ownership or written authorization.
   - Perform destructive exploitation, denial-of-service attacks, or credential theft.
   - Mutate original digital forensics evidence files.

## Reporting Security Issues
Do not open public issues with live exploits or credentials. Report security flaws responsibly via private maintainer channels.
