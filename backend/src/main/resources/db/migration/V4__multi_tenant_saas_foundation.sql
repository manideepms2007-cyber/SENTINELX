-- =============================================================================
-- SENTINELX - Phase 3.5: Multi-Tenant Developer Testing Platform Foundation (V4)
-- Adds: organizations, organization_members, api_keys, assessments,
--       and tenant/onboarding extensions to projects, assets, scans, test_executions
-- =============================================================================

CREATE TABLE IF NOT EXISTS organizations (
    id         BIGSERIAL PRIMARY KEY,
    slug       VARCHAR(64)  NOT NULL UNIQUE,
    name       VARCHAR(140) NOT NULL,
    plan_tier  VARCHAR(32)  NOT NULL DEFAULT 'DEVELOPER',
    owner_id   BIGINT       NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_organizations_plan_tier CHECK (plan_tier IN ('DEVELOPER', 'TEAM', 'ENTERPRISE'))
);

CREATE TABLE IF NOT EXISTS organization_members (
    id              BIGSERIAL PRIMARY KEY,
    organization_id BIGINT      NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    user_id         BIGINT      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    org_role        VARCHAR(32) NOT NULL,
    joined_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_org_members_org_user UNIQUE (organization_id, user_id),
    CONSTRAINT chk_org_members_role CHECK (org_role IN ('OWNER', 'ADMIN', 'DEVELOPER', 'VIEWER'))
);

CREATE INDEX IF NOT EXISTS idx_org_members_user_id ON organization_members (user_id);

ALTER TABLE projects
    ADD COLUMN IF NOT EXISTS organization_id BIGINT REFERENCES organizations (id) ON DELETE CASCADE;

CREATE INDEX IF NOT EXISTS idx_projects_org_id ON projects (organization_id);

ALTER TABLE assets
    ADD COLUMN IF NOT EXISTS repository_url VARCHAR(512),
    ADD COLUMN IF NOT EXISTS verification_method VARCHAR(32) NOT NULL DEFAULT 'ADMIN_APPROVAL',
    ADD COLUMN IF NOT EXISTS verification_token VARCHAR(128),
    ADD COLUMN IF NOT EXISTS verified_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS agent_id VARCHAR(64);

ALTER TABLE assets
    ADD CONSTRAINT chk_assets_verification_method CHECK (
        verification_method IN (
            'ADMIN_APPROVAL', 'HTTP_WELL_KNOWN', 'DNS_TXT', 'GITHUB_APP', 'AGENT_TOKEN', 'LOCAL_LAB'
        )
    );

CREATE TABLE IF NOT EXISTS api_keys (
    id              BIGSERIAL PRIMARY KEY,
    organization_id BIGINT       NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    project_id      BIGINT       REFERENCES projects (id) ON DELETE CASCADE,
    created_by      BIGINT       REFERENCES users (id) ON DELETE SET NULL,
    name            VARCHAR(120) NOT NULL,
    key_prefix      VARCHAR(24)  NOT NULL,
    key_hash        VARCHAR(128) NOT NULL UNIQUE,
    scopes          VARCHAR(255) NOT NULL,
    expires_at      TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    last_used_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_api_keys_org_active ON api_keys (organization_id, revoked_at);

CREATE TABLE IF NOT EXISTS assessments (
    id                   BIGSERIAL PRIMARY KEY,
    organization_id      BIGINT      REFERENCES organizations (id) ON DELETE CASCADE,
    project_id           BIGINT      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    asset_id             BIGINT      NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    assessment_key       VARCHAR(48) NOT NULL UNIQUE,
    mode                 VARCHAR(24) NOT NULL,
    categories_json      JSONB       NOT NULL DEFAULT '[]'::jsonb,
    status               VARCHAR(32) NOT NULL DEFAULT 'QUEUED',
    trigger_source       VARCHAR(32) NOT NULL DEFAULT 'DASHBOARD',
    parent_assessment_id BIGINT      REFERENCES assessments (id) ON DELETE SET NULL,
    triggered_by         BIGINT      REFERENCES users (id) ON DELETE SET NULL,
    created_by_key_id    BIGINT      REFERENCES api_keys (id) ON DELETE SET NULL,
    summary_json         JSONB       NOT NULL DEFAULT '{}'::jsonb,
    started_at           TIMESTAMPTZ,
    completed_at         TIMESTAMPTZ,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_assessments_mode CHECK (mode IN ('BLACK_BOX', 'WHITE_BOX', 'FULL')),
    CONSTRAINT chk_assessments_status CHECK (
        status IN ('QUEUED', 'RUNNING', 'COMPLETED', 'FAILED', 'BLOCKED_BY_POLICY')
    ),
    CONSTRAINT chk_assessments_trigger CHECK (
        trigger_source IN ('DASHBOARD', 'REST_API', 'CLI', 'GITHUB_ACTION', 'WEBHOOK', 'RETEST')
    )
);

CREATE INDEX IF NOT EXISTS idx_assessments_project_created ON assessments (project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_assessments_org_status ON assessments (organization_id, status);

ALTER TABLE scans
    ADD COLUMN IF NOT EXISTS assessment_id BIGINT REFERENCES assessments (id) ON DELETE SET NULL;

ALTER TABLE test_executions
    ADD COLUMN IF NOT EXISTS assessment_id BIGINT REFERENCES assessments (id) ON DELETE SET NULL;
