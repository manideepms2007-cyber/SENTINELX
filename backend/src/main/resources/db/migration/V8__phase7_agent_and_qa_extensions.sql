-- =============================================================================
-- SENTINELX - Phase 7: Container Isolation, Multi-Step QA Traces & Runner Agents (V8)
-- =============================================================================

ALTER TABLE test_executions
    ADD COLUMN IF NOT EXISTS trace_path VARCHAR(512);

CREATE TABLE IF NOT EXISTS runner_agents (
    id BIGSERIAL PRIMARY KEY,
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    created_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
    agent_key VARCHAR(64) NOT NULL UNIQUE,
    display_name VARCHAR(120) NOT NULL,
    token_prefix VARCHAR(24) NOT NULL,
    token_hash VARCHAR(128) NOT NULL UNIQUE,
    hostname VARCHAR(255),
    capabilities VARCHAR(255) NOT NULL DEFAULT 'DOCKER,PLAYWRIGHT,LOCALHOST',
    status VARCHAR(24) NOT NULL DEFAULT 'REGISTERED',
    last_heartbeat_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_runner_agents_org ON runner_agents (organization_id);
CREATE INDEX IF NOT EXISTS idx_runner_agents_status ON runner_agents (status);
