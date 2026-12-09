-- =============================================================================
-- SENTINELX - Expand chk_scans_type to allow AI_LLM_SECURITY, SECRETS & ASPM (V12)
-- =============================================================================

ALTER TABLE scans
    DROP CONSTRAINT IF EXISTS chk_scans_type;

ALTER TABLE scans
    ADD CONSTRAINT chk_scans_type CHECK (
        scan_type IN (
            'VULNERABILITY',
            'API_SECURITY',
            'NETWORK',
            'SAST',
            'SCA',
            'AI_LLM_SECURITY',
            'SECRETS',
            'ASPM'
        )
    );
