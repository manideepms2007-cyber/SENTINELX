# 01. Project Overview — SENTINELX

## Core Vision
> **SentinelX is a multi-tenant, AI-powered Software Quality Assurance and Cybersecurity Testing Platform that enables developers and engineering teams to connect their applications, run automated Black-box and White-box testing assessments, identify defects and vulnerabilities, and receive actionable insights and remediation guidance through a unified self-service platform.**

Instead of acting solely as an internal single-operator scanner tool, SentinelX is architected as a **developer testing SaaS platform**: developers sign up to provision an isolated organization workspace, onboard their web apps, REST APIs, GitHub repositories, or self-hosted agents, verify target ownership, choose across 10 QA and security testing categories (or launch a Full Application Assessment), and receive unified QA, security, and AI remediation results.

## Core Capabilities (Modular Multi-Tenant Architecture)
- **Multi-Tenant Control Plane (`backend/`):** Modular Spring Boot 3.5 monolith managing Developer Organizations/Workspaces, two-layer RBAC (`OWNER`, `ADMIN`, `DEVELOPER`, `VIEWER` + Platform roles), Application Onboarding & Ownership Verification, Scoped CI/CD API Keys (`sx_live_*`), and Unified Assessment Orchestration.
- **QA Automation Engine (`qa-engine/`):** Multi-module Java engine covering Functional QA, UI Testing (Playwright tracing + Selenium WebDriver), Regression, API contract validation, Performance latency checks, Accessibility, and Compatibility validation with screenshots and trace archives.
- **Security & API Assessment Engine (`security-engine/`):** Authorized Black-box DAST & API security (OWASP ZAP, auth/IDOR/rate-limit probes), White-box SAST, SCA, and secret scanning (Semgrep, Trivy, Gitleaks), target auto-discovery, sandbox execution policies, and self-hosted runner coordination.
- **AI Intelligence Engine (`ai-engine/`):** Severity scoring, finding deduplication, exploitability correlation, false-positive filtering, and developer-ready plain-English remediation playbooks.
- **Digital Forensics & Custody (`forensics-engine/`):** Read-only SHA-256 chain-of-custody evidence hashing and tamper-evident report exports.
- **Developer SaaS Dashboard (`frontend/`):** React 19 + TypeScript + Tailwind CSS multi-tenant workspace switcher, app onboarding & ownership verifier, 10-category Assessment Runner, CI/CD API key console, and executive/developer scorecards.

## Safety & Responsible Testing Mandate
All active probing and automated security scans remain strictly gated behind **tenant isolation**, **target ownership verification** (HTTP well-known, DNS TXT, GitHub repo verification, self-hosted agent token, Local Lab loopback challenge, or explicit Admin approval), **SSRF/cloud-metadata IP blocks**, and immutable audit trails (`SECURITY.md`).
