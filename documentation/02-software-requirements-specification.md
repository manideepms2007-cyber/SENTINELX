# 02. Software Requirements Specification (Developer SaaS Platform)

## 1. Functional Requirements
- **FR-1 Multi-Tenant Developer Workspaces & Isolation:** Developers signing up via self-service automatically receive a dedicated organization workspace (`OWNER` role), can invite team members (`OWNER`, `ADMIN`, `DEVELOPER`, `VIEWER`), and are strictly isolated (`403 ACCESS_DENIED`) from all other organizations' projects, assets, keys, and assessments.
- **FR-2 Application Onboarding & Ownership Verification:** Developers can register Web Apps (`base_url_or_host`), REST APIs, GitHub repositories (`repository_url`), or self-hosted staging targets (`agent_id`) and verify ownership via cryptographic challenge workflows (`HTTP_WELL_KNOWN`, `DNS_TXT`, `GITHUB_APP`, `AGENT_TOKEN`, loopback `LOCAL_LAB`, or Admin governance override) before active assessments execute.
- **FR-3 Unified Assessment Configuration (10 Categories + Full Preset):** Developers can configure `BLACK_BOX` (live URL/API), `WHITE_BOX` (GitHub repository SAST/SCA), or `FULL` assessments across all 10 testing categories (`FUNCTIONAL_QA`, `UI_TESTING`, `REGRESSION_TESTING`, `API_TESTING`, `PERFORMANCE_TESTING`, `SECURITY_TESTING`, `DEPENDENCY_TESTING`, `CONFIGURATION_TESTING`, `ACCESSIBILITY_TESTING`, `COMPATIBILITY_TESTING`), with one-click retesting linked to parent runs.
- **FR-4 CI/CD & API Integration:** Organizations can mint and revoke SHA-256 hashed, organization- and project-scoped API keys (`X-API-Key: sx_live_*`) with granular permissions (`READ`, `SCOPE_WRITE`, `ASSESS_RUN`) for GitHub Actions, CLI, and automated pipelines.
- **FR-5 QA Automation Engine (`qa-engine/`):** Support Functional, UI, Regression, API, Performance, Accessibility, and Compatibility execution with failure screenshots, telemetry, and persisted run history (Phases 4 & 10).
- **FR-6 Vulnerability, API & Code Scanning (`security-engine/`):** Run non-destructive DAST, SAST, SCA, container, IaC, and network probes via ZAP, Semgrep, Trivy, Gitleaks, and Nmap with strict allowlist enforcement and finding deduplication (Phases 5–7).
- **FR-7 AI Remediation & Risk Intelligence (`ai-engine/`):** Prioritize findings, explain impact/root cause/recommended fix/verification steps in developer language, and reduce false positives without confirming unverified findings (Phase 8).
- **FR-8 Digital Forensics & Evidence Export (`forensics-engine/`):** Maintain SHA-256 custody hashes on screenshots, scanner payloads, and compliance reports without mutating original evidence (Phase 9).

## 2. Non-Functional Requirements
- **NFR-1 Tenant Boundary Integrity:** Every project, asset, scope validation, API key, and assessment endpoint enforces tenant membership + role + API-key scope verification prior to execution.
- **NFR-2 SSRF & Scope Hardening:** Cloud metadata hosts (`169.254.169.254`, `metadata.google.internal`), embedded URL credentials, mismatched ports, and unverified targets are rejected fail-closed (`403 SCOPE_VIOLATION`) and logged in `audit_logs`.
- **NFR-3 Resource Efficiency:** Profile-gated Docker Compose stack (`core`, `docs`, `graph`, `events`, `lab`) runnable within a 16 GB RAM Windows 11 development laptop.
- **NFR-4 Maintainability:** Strict SOLID domain boundaries, Checkstyle `0`-violation gate, Ruff/Pytest checks, Vitest/ESLint checks, and phase-by-phase regression suites.
