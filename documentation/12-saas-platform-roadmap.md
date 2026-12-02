# 12. SentinelX Multi-Tenant SaaS Platform 15-Phase Roadmap

This roadmap aligns all platform phases with the multi-tenant developer testing SaaS architecture introduced in **Phase 3.5**.

| Phase | Title | Status | Key Deliverables |
|---|---|---|---|
| **Phase 0–1** | Governance, Monorepo & Modular Control Plane | Completed | Safety policies, monorepo structure, Spring Boot Control Plane, FastAPI Security Engine scaffold, React dashboard shell |
| **Phase 2** | Polyglot Database & Graph Topology | Completed | Flyway `V1`–`V2`, PostgreSQL 17, Redis 7, MongoDB strict validators, Neo4j graph constraints, automated backup scripts |
| **Phase 3** | Authentication, RBAC & Target Scope Guardrails | Completed | HS256 JWT, refresh token rotation, Redis token blacklist, 5-attempt lockout, fail-closed `TargetScopeService` & `AllowlistGuard` |
| **Phase 3.5** | **Multi-Tenant Developer SaaS Foundation** | **Completed** | Flyway `V4`, Organizations & Team RBAC, self-service ownership verification (`HTTP_WELL_KNOWN`/`DNS_TXT`/`GITHUB_APP`/`AGENT_TOKEN`/`LOCAL_LAB`), scoped `X-API-Key` CI/CD keys, Unified Assessments (`BLACK_BOX`/`WHITE_BOX`/`FULL`/`RETEST`, 10 testing categories), Developer SaaS React Console |
| **Phase 4** | **QA Automation Engine (`qa-engine/` & Control Plane)** | **Completed** | Playwright/Chrome/DOM UI runner, REST Assured API tests, Performance/Accessibility/Compatibility probes scoped per tenant `AssessmentEntity`, screenshot artifact capture (`reports/qa/screenshots/`), `test_cases`/`test_executions`/`bug_reports` persistence, and Live Monitor & Defect Triage UI |
| **Phase 5** | **White-Box SAST, SCA & Configuration Scanning** | **Completed** | Safe HTTP(S) repository ingestion (`repository_url`), Semgrep AST SAST & IaC/Config rules, Trivy SCA manifest/CVE & PURL analyzer, redacted Gitleaks secret scanner, Flyway `V5` vulnerability metadata, MongoDB `scanner_outputs`/`scan_metadata`, Neo4j dependency graph, and live SAST/SCA workbench UI |
| **Phase 6** | Black-Box DAST & API Security Testing | Next | Authorized OWASP ZAP automation, IDOR/BOLA/BFLA auth testing, header/TLS checks via `AllowlistGuard` |
| **Phase 7** | Container, Host & Self-Hosted Agent Runner | Planned | Nmap/Trivy image inspection and outbound-only WebSocket/REST self-hosted agent (`agent_id`) for developer localhost/private staging environments |
| **Phase 8** | AI Analysis & Actionable Developer Guidance | Planned | Scikit-learn/XGBoost/PyTorch triage generating per-issue "What, Where, Why, Severity, Impact, Recommended Fix, How to Verify" summaries |
| **Phase 9** | Digital Forensics & Tamper-Evident Reports | Planned | SHA-256 chain-of-custody artifact hashing, compliance PDF/SARIF/JSON exports scoped per organization |
| **Phase 10** | One-Click Retesting, Diff & Regression Engine | Planned | Automatic retest comparison (`parent_assessment_id`), "Fixed vs Still Vulnerable vs Newly Introduced" release gates |
| **Phase 11** | Event-Driven Kafka Pipeline & Webhooks | Planned | Apache Kafka assessment job dispatch, GitHub PR check-runs/comments, Slack/Teams webhooks |
| **Phase 12** | Developer Analytics, Trends & Scorecards | Planned | D3.js/Chart.js risk trends, pass/fail release readiness gates, MTTR metrics |
| **Phase 13** | Hardening, Load Testing & Penetration Self-Audit | Planned | Cross-tenant isolation chaos tests, SSRF fuzzing, latency benchmarks |
| **Phase 14** | Production Packaging & Deployment Readiness | Planned | Containers, Kubernetes Helm/manifests, Terraform IaC, Prometheus/Grafana observability |
