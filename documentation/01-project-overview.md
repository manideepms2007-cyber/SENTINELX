# 01. Project Overview — SENTINELX

## Purpose
SentinelX is an integrated cybersecurity, vulnerability intelligence, digital forensics, and QA automation platform engineered to validate software quality and application security from a unified control plane.

## Core Capabilities (Phased Roadmap)
- **Control Plane (`backend/`):** Modular Spring Boot monolith managing projects, authorized assets, RBAC, orchestration, and reporting.
- **QA Automation (`qa-engine/`):** Multi-module Java automation framework (Selenium, Playwright, REST Assured, TestNG, JUnit 5).
- **Security Assessment (`security-engine/`):** Authorized integration of OWASP ZAP, Semgrep, Trivy, and Nmap, plus dedicated API security testing.
- **AI Vulnerability Intelligence (`ai-engine/`):** Baseline-benchmarked ML classification, severity prediction, duplicate clustering, and false-positive filtering with human-in-the-loop review.
- **Digital Forensics (`forensics-engine/`):** Read-only SHA-256 evidence registration and chain-of-custody verification.
- **Operations Dashboard (`frontend/`):** React + Tailwind CSS + D3.js + Chart.js interface.

## Safety Mandate
All active testing is strictly gated behind target allowlists and explicit authorization records (`SECURITY.md`).

