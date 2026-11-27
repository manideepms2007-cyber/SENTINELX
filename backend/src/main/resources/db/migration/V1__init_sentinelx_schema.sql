-- =============================================================================
-- SENTINELX - Phase 2: Initial PostgreSQL Relational Schema (Flyway V1)
-- Covers: roles, users, projects, assets, scans, vulnerabilities,
--         test_cases, test_executions, bug_reports, security_events, audit_logs
-- =============================================================================

CREATE TABLE IF NOT EXISTS roles (
    id          BIGSERIAL PRIMARY KEY,
    name        VARCHAR(64)  NOT NULL UNIQUE,
    description VARCHAR(255) NOT NULL,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_roles_name CHECK (
        name IN ('ADMINISTRATOR', 'SECURITY_ANALYST', 'QA_ENGINEER', 'VIEWER')
    )
);

CREATE TABLE IF NOT EXISTS users (
    id                    BIGSERIAL PRIMARY KEY,
    username              VARCHAR(64)  NOT NULL UNIQUE,
    email                 VARCHAR(160) NOT NULL UNIQUE,
    password_hash         VARCHAR(255) NOT NULL,
    full_name             VARCHAR(120) NOT NULL,
    role_id               BIGINT       NOT NULL REFERENCES roles (id) ON DELETE RESTRICT,
    enabled               BOOLEAN      NOT NULL DEFAULT TRUE,
    failed_login_attempts INTEGER      NOT NULL DEFAULT 0,
    locked_until          TIMESTAMPTZ,
    created_at            TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_users_failed_attempts_non_negative CHECK (failed_login_attempts >= 0),
    CONSTRAINT chk_users_email_format CHECK (POSITION('@' IN email) > 1)
);

CREATE TABLE IF NOT EXISTS projects (
    id          BIGSERIAL PRIMARY KEY,
    project_key VARCHAR(40)  NOT NULL UNIQUE,
    name        VARCHAR(140) NOT NULL,
    description TEXT,
    owner_id    BIGINT       NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    environment VARCHAR(32)  NOT NULL DEFAULT 'LAB',
    status      VARCHAR(32)  NOT NULL DEFAULT 'ACTIVE',
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_projects_environment CHECK (environment IN ('LAB', 'STAGING', 'SANDBOX', 'DEV')),
    CONSTRAINT chk_projects_status CHECK (status IN ('ACTIVE', 'PAUSED', 'ARCHIVED'))
);

CREATE TABLE IF NOT EXISTS assets (
    id                BIGSERIAL PRIMARY KEY,
    project_id        BIGINT       NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name              VARCHAR(140) NOT NULL,
    asset_type        VARCHAR(32)  NOT NULL,
    base_url_or_host  VARCHAR(255) NOT NULL,
    is_authorized     BOOLEAN      NOT NULL DEFAULT FALSE,
    authorization_ref VARCHAR(160),
    authorized_by     BIGINT       REFERENCES users (id) ON DELETE SET NULL,
    authorized_at     TIMESTAMPTZ,
    criticality       VARCHAR(16)  NOT NULL DEFAULT 'MEDIUM',
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_assets_project_target UNIQUE (project_id, base_url_or_host),
    CONSTRAINT chk_assets_type CHECK (
        asset_type IN ('WEB_APP', 'REST_API', 'HOST', 'CONTAINER_IMAGE', 'REPOSITORY')
    ),
    CONSTRAINT chk_assets_criticality CHECK (criticality IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    CONSTRAINT chk_assets_auth_requires_ref CHECK (
        (NOT is_authorized) OR (authorization_ref IS NOT NULL AND LENGTH(TRIM(authorization_ref)) > 0)
    )
);

CREATE TABLE IF NOT EXISTS scans (
    id                  BIGSERIAL PRIMARY KEY,
    project_id          BIGINT      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    asset_id            BIGINT      NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    scan_type           VARCHAR(32) NOT NULL,
    scanner_name        VARCHAR(64) NOT NULL,
    profile             VARCHAR(32) NOT NULL DEFAULT 'SAFE',
    status              VARCHAR(32) NOT NULL DEFAULT 'QUEUED',
    triggered_by        BIGINT      REFERENCES users (id) ON DELETE SET NULL,
    started_at          TIMESTAMPTZ,
    completed_at        TIMESTAMPTZ,
    raw_evidence_doc_id VARCHAR(64),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_scans_type CHECK (
        scan_type IN ('VULNERABILITY', 'API_SECURITY', 'NETWORK', 'SAST', 'SCA')
    ),
    CONSTRAINT chk_scans_profile CHECK (profile IN ('SAFE', 'STANDARD', 'PASSIVE')),
    CONSTRAINT chk_scans_status CHECK (
        status IN ('QUEUED', 'SCOPE_VALIDATED', 'RUNNING', 'COMPLETED', 'FAILED', 'BLOCKED_BY_POLICY')
    ),
    CONSTRAINT chk_scans_time_order CHECK (
        completed_at IS NULL OR started_at IS NULL OR completed_at >= started_at
    )
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id              BIGSERIAL PRIMARY KEY,
    project_id      BIGINT       NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    asset_id        BIGINT       NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    scan_id         BIGINT       REFERENCES scans (id) ON DELETE SET NULL,
    fingerprint     VARCHAR(128) NOT NULL,
    title           VARCHAR(200) NOT NULL,
    description     TEXT         NOT NULL,
    cwe_id          VARCHAR(32),
    owasp_category  VARCHAR(64),
    severity        VARCHAR(16)  NOT NULL,
    cvss_score      NUMERIC(3,1) NOT NULL DEFAULT 0.0,
    status          VARCHAR(24)  NOT NULL DEFAULT 'OPEN',
    remediation     TEXT,
    ai_confidence   NUMERIC(4,3),
    human_verified  BOOLEAN      NOT NULL DEFAULT FALSE,
    detected_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_vulnerabilities_asset_fingerprint UNIQUE (asset_id, fingerprint),
    CONSTRAINT chk_vuln_severity CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
    CONSTRAINT chk_vuln_cvss CHECK (cvss_score >= 0.0 AND cvss_score <= 10.0),
    CONSTRAINT chk_vuln_status CHECK (
        status IN ('OPEN', 'TRIAGED', 'IN_PROGRESS', 'RESOLVED', 'FALSE_POSITIVE', 'ACCEPTED_RISK')
    ),
    CONSTRAINT chk_vuln_ai_confidence CHECK (
        ai_confidence IS NULL OR (ai_confidence >= 0.0 AND ai_confidence <= 1.0)
    )
);

CREATE TABLE IF NOT EXISTS test_cases (
    id          BIGSERIAL PRIMARY KEY,
    project_id  BIGINT       NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    case_key    VARCHAR(48)  NOT NULL,
    title       VARCHAR(200) NOT NULL,
    suite_type  VARCHAR(32)  NOT NULL,
    priority    VARCHAR(8)   NOT NULL DEFAULT 'P2',
    automated   BOOLEAN      NOT NULL DEFAULT TRUE,
    active      BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_test_cases_project_key UNIQUE (project_id, case_key),
    CONSTRAINT chk_test_cases_suite CHECK (suite_type IN ('UI', 'API', 'REGRESSION', 'SECURITY_QA')),
    CONSTRAINT chk_test_cases_priority CHECK (priority IN ('P0', 'P1', 'P2', 'P3'))
);

CREATE TABLE IF NOT EXISTS test_executions (
    id                 BIGSERIAL PRIMARY KEY,
    test_case_id       BIGINT      NOT NULL REFERENCES test_cases (id) ON DELETE CASCADE,
    asset_id           BIGINT      REFERENCES assets (id) ON DELETE SET NULL,
    execution_batch_id VARCHAR(64) NOT NULL,
    status             VARCHAR(16) NOT NULL,
    duration_ms        BIGINT      NOT NULL DEFAULT 0,
    browser_or_client  VARCHAR(64),
    failure_reason     TEXT,
    screenshot_path    VARCHAR(255),
    executed_by        BIGINT      REFERENCES users (id) ON DELETE SET NULL,
    executed_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_test_exec_status CHECK (status IN ('PASSED', 'FAILED', 'SKIPPED', 'ERROR')),
    CONSTRAINT chk_test_exec_duration CHECK (duration_ms >= 0)
);

CREATE TABLE IF NOT EXISTS bug_reports (
    id                BIGSERIAL PRIMARY KEY,
    project_id        BIGINT       NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    test_execution_id BIGINT       REFERENCES test_executions (id) ON DELETE SET NULL,
    vulnerability_id  BIGINT       REFERENCES vulnerabilities (id) ON DELETE SET NULL,
    bug_key           VARCHAR(48)  NOT NULL UNIQUE,
    title             VARCHAR(200) NOT NULL,
    description       TEXT         NOT NULL,
    severity          VARCHAR(16)  NOT NULL,
    status            VARCHAR(24)  NOT NULL DEFAULT 'OPEN',
    reported_by       BIGINT       REFERENCES users (id) ON DELETE SET NULL,
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_bug_severity CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    CONSTRAINT chk_bug_status CHECK (status IN ('OPEN', 'IN_PROGRESS', 'VERIFIED', 'CLOSED')),
    CONSTRAINT chk_bug_has_source_or_desc CHECK (LENGTH(TRIM(description)) > 0)
);

CREATE TABLE IF NOT EXISTS security_events (
    id             BIGSERIAL PRIMARY KEY,
    project_id     BIGINT       REFERENCES projects (id) ON DELETE CASCADE,
    asset_id       BIGINT       REFERENCES assets (id) ON DELETE SET NULL,
    event_type     VARCHAR(64)  NOT NULL,
    severity       VARCHAR(16)  NOT NULL,
    source_module  VARCHAR(64)  NOT NULL,
    correlation_id VARCHAR(64),
    summary        VARCHAR(255) NOT NULL,
    payload_json   JSONB        NOT NULL DEFAULT '{}'::jsonb,
    occurred_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_sec_event_severity CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'))
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id             BIGSERIAL PRIMARY KEY,
    actor_user_id  BIGINT       REFERENCES users (id) ON DELETE SET NULL,
    actor_username VARCHAR(64)  NOT NULL,
    action         VARCHAR(96)  NOT NULL,
    resource_type  VARCHAR(64)  NOT NULL,
    resource_id    VARCHAR(64),
    outcome        VARCHAR(16)  NOT NULL,
    ip_address     VARCHAR(64),
    correlation_id VARCHAR(64),
    details_json   JSONB        NOT NULL DEFAULT '{}'::jsonb,
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_audit_outcome CHECK (outcome IN ('SUCCESS', 'DENIED', 'FAILURE'))
);

-- =============================================================================
-- Performance & Operational Indexes
-- =============================================================================
CREATE INDEX IF NOT EXISTS idx_users_role_id ON users (role_id);
CREATE INDEX IF NOT EXISTS idx_projects_owner_id ON projects (owner_id);
CREATE INDEX IF NOT EXISTS idx_assets_project_authorized ON assets (project_id, is_authorized);
CREATE INDEX IF NOT EXISTS idx_scans_project_status_created ON scans (project_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_asset_id ON scans (asset_id);
CREATE INDEX IF NOT EXISTS idx_vuln_project_sev_status ON vulnerabilities (project_id, severity, status);
CREATE INDEX IF NOT EXISTS idx_vuln_scan_id ON vulnerabilities (scan_id);
CREATE INDEX IF NOT EXISTS idx_vuln_cwe ON vulnerabilities (cwe_id);
CREATE INDEX IF NOT EXISTS idx_test_cases_project_suite ON test_cases (project_id, suite_type);
CREATE INDEX IF NOT EXISTS idx_test_exec_case_executed ON test_executions (test_case_id, executed_at DESC);
CREATE INDEX IF NOT EXISTS idx_test_exec_batch ON test_executions (execution_batch_id);
CREATE INDEX IF NOT EXISTS idx_bug_reports_project_status ON bug_reports (project_id, status);
CREATE INDEX IF NOT EXISTS idx_sec_events_project_occurred ON security_events (project_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_sec_events_type_sev ON security_events (event_type, severity);
CREATE INDEX IF NOT EXISTS idx_sec_events_payload_gin ON security_events USING GIN (payload_json);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_created ON audit_logs (actor_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_resource ON audit_logs (resource_type, resource_id);

