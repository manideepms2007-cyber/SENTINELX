# 02. Software Requirements Specification (Baseline)

## 1. Functional Requirements
- **FR-1 Target Governance:** Applications and hosts must be allowlisted and explicitly authorized prior to any QA or security execution.
- **FR-2 Modular Control Plane:** Expose versioned REST APIs under `/api/v1/**` with correlation IDs and standardized error envelopes.
- **FR-3 QA Automation:** Support UI, API, and regression testing with failure screenshots, coverage metrics, and persisted run history (Phase 4).
- **FR-4 Vulnerability & Network Scanning:** Run non-destructive scans via ZAP, Semgrep, Trivy, and Nmap with finding deduplication and status tracking (Phases 5-7).
- **FR-5 AI Intelligence:** Predict severity and false-positive likelihood against documented datasets; never confirm findings without human evidence review (Phase 8).
- **FR-6 Digital Forensics:** Record immutable SHA-256 hashes without mutating original evidence (Phase 9).

## 2. Non-Functional Requirements
- **NFR-1 Resource Efficiency:** Profile-gated Docker Compose stack runnable within a 16 GB RAM Windows 11 development host.
- **NFR-2 Security & Auditability:** Role-based access control (Admin, Security Analyst, QA Engineer, Viewer), zero hardcoded secrets, and structured audit trails.
- **NFR-3 Maintainability:** Strict SOLID modular boundaries and automated tests per phase.

