-- =============================================================================
-- SENTINELX - Phase 5: White-Box SAST, SCA & Secret Metadata Extensions (V5)
-- =============================================================================

ALTER TABLE vulnerabilities
    ADD COLUMN IF NOT EXISTS scanner_name VARCHAR(64),
    ADD COLUMN IF NOT EXISTS rule_id VARCHAR(128),
    ADD COLUMN IF NOT EXISTS file_path VARCHAR(512),
    ADD COLUMN IF NOT EXISTS line_number INTEGER,
    ADD COLUMN IF NOT EXISTS package_purl VARCHAR(255),
    ADD COLUMN IF NOT EXISTS fixed_version VARCHAR(64),
    ADD COLUMN IF NOT EXISTS code_snippet TEXT;

CREATE INDEX IF NOT EXISTS idx_vuln_scanner_name ON vulnerabilities (scanner_name);
CREATE INDEX IF NOT EXISTS idx_vuln_package_purl ON vulnerabilities (package_purl);
