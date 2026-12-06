-- =============================================================================
-- SENTINELX - Phase 6: Black-Box DAST & API Security Metadata Extensions (V6)
-- =============================================================================

ALTER TABLE vulnerabilities
    ADD COLUMN IF NOT EXISTS endpoint_url VARCHAR(512),
    ADD COLUMN IF NOT EXISTS http_method VARCHAR(16),
    ADD COLUMN IF NOT EXISTS evidence TEXT;

CREATE INDEX IF NOT EXISTS idx_vuln_endpoint_url ON vulnerabilities (endpoint_url);
