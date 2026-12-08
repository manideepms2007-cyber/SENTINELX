-- =============================================================================
-- SENTINELX - ASPM Enrichment, QA Triage, Root-Cause Trails & AI Test Specs (V9)
-- =============================================================================

ALTER TABLE vulnerabilities
    ADD COLUMN IF NOT EXISTS reachability_status VARCHAR(48),
    ADD COLUMN IF NOT EXISTS epss_score NUMERIC(4, 3),
    ADD COLUMN IF NOT EXISTS in_cisa_kev BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS aspm_risk_score NUMERIC(5, 1),
    ADD COLUMN IF NOT EXISTS aspm_priority_tier VARCHAR(32);

CREATE INDEX IF NOT EXISTS idx_vuln_aspm_tier ON vulnerabilities (aspm_priority_tier);

ALTER TABLE test_executions
    ADD COLUMN IF NOT EXISTS failure_category VARCHAR(32),
    ADD COLUMN IF NOT EXISTS healed_locator_count INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS healing_summary TEXT,
    ADD COLUMN IF NOT EXISTS dom_digest VARCHAR(64);

CREATE TABLE IF NOT EXISTS ai_rca_reports (
    id BIGSERIAL PRIMARY KEY,
    project_id BIGINT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    created_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
    primary_category VARCHAR(40) NOT NULL,
    faithfulness_score NUMERIC(4, 3) NOT NULL DEFAULT 1.000,
    observed_facts_count INT NOT NULL DEFAULT 0,
    inferred_count INT NOT NULL DEFAULT 0,
    hypotheses_count INT NOT NULL DEFAULT 0,
    executive_summary TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ai_rca_project ON ai_rca_reports (project_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ai_generated_test_specs (
    id BIGSERIAL PRIMARY KEY,
    project_id BIGINT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    created_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
    spec_key VARCHAR(48) NOT NULL,
    suite_type VARCHAR(24) NOT NULL,
    title VARCHAR(255) NOT NULL,
    target_url VARCHAR(512),
    priority VARCHAR(8) NOT NULL DEFAULT 'P1',
    framework VARCHAR(32) NOT NULL,
    evidence_level VARCHAR(24) NOT NULL,
    rationale TEXT NOT NULL,
    code_preview TEXT NOT NULL,
    dedup_fingerprint VARCHAR(64) NOT NULL,
    review_status VARCHAR(24) NOT NULL DEFAULT 'PENDING_REVIEW',
    reviewed_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
    reviewed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (project_id, dedup_fingerprint)
);

CREATE INDEX IF NOT EXISTS idx_ai_gen_tests_project ON ai_generated_test_specs (project_id, created_at DESC);
