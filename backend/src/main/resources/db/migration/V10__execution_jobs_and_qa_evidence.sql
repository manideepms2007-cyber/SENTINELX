-- =============================================================================
-- SENTINELX - Execution Manager Jobs, Self-Hosted Agent Quotas & Evidence Store
-- =============================================================================

ALTER TABLE runner_agents
    ADD COLUMN IF NOT EXISTS allowed_scopes VARCHAR(255) NOT NULL DEFAULT 'QA_RUN,API_CONTRACT,API_MUTATION',
    ADD COLUMN IF NOT EXISTS max_concurrent_jobs INT NOT NULL DEFAULT 2,
    ADD COLUMN IF NOT EXISTS current_active_jobs INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS token_expires_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS execution_jobs (
    id BIGSERIAL PRIMARY KEY,
    job_key VARCHAR(64) NOT NULL UNIQUE,
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id BIGINT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    assessment_id BIGINT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    assigned_agent_id BIGINT REFERENCES runner_agents(id) ON DELETE SET NULL,
    job_type VARCHAR(48) NOT NULL,
    execution_target VARCHAR(32) NOT NULL DEFAULT 'CONTROL_PLANE_SANDBOX',
    status VARCHAR(24) NOT NULL DEFAULT 'QUEUED',
    priority VARCHAR(16) NOT NULL DEFAULT 'NORMAL',
    attempt_count INT NOT NULL DEFAULT 0,
    max_retries INT NOT NULL DEFAULT 1,
    timeout_seconds INT NOT NULL DEFAULT 120,
    lease_token_hash VARCHAR(128),
    lease_expires_at TIMESTAMPTZ,
    sandbox_policy_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    request_payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    result_summary_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    failure_reason TEXT,
    created_by_username VARCHAR(120),
    queued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    leased_at TIMESTAMPTZ,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_exec_jobs_org_status
    ON execution_jobs (organization_id, status, queued_at ASC);
CREATE INDEX IF NOT EXISTS idx_exec_jobs_assessment
    ON execution_jobs (assessment_id, created_at DESC);

CREATE TABLE IF NOT EXISTS qa_evidence_artifacts (
    id BIGSERIAL PRIMARY KEY,
    project_id BIGINT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    assessment_id BIGINT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    execution_job_id BIGINT REFERENCES execution_jobs(id) ON DELETE SET NULL,
    test_execution_id BIGINT REFERENCES test_executions(id) ON DELETE SET NULL,
    artifact_type VARCHAR(48) NOT NULL,
    file_name VARCHAR(255) NOT NULL,
    content_type VARCHAR(120) NOT NULL,
    byte_size BIGINT NOT NULL DEFAULT 0,
    sha256_digest VARCHAR(64),
    storage_backend VARCHAR(24) NOT NULL DEFAULT 'LOCAL_FS',
    relative_path VARCHAR(512),
    inline_text TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_qa_evidence_assessment
    ON qa_evidence_artifacts (assessment_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_qa_evidence_job
    ON qa_evidence_artifacts (execution_job_id);
