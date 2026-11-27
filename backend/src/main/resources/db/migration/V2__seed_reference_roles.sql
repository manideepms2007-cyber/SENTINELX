-- =============================================================================
-- SENTINELX - Phase 2: Canonical RBAC Role Seed (Flyway V2)
-- =============================================================================

INSERT INTO roles (name, description)
VALUES
    ('ADMINISTRATOR', 'Full platform governance, allowlist approval, and user management'),
    ('SECURITY_ANALYST', 'Execute authorized security scans, triage vulnerabilities, and review AI signals'),
    ('QA_ENGINEER', 'Manage automated UI/API/regression suites and inspect test execution artifacts'),
    ('VIEWER', 'Read-only access to dashboards, metrics, and published reports')
ON CONFLICT (name) DO NOTHING;

