-- =============================================================================
-- SENTINELX - Phase 5.5: Platform Stabilization & Concurrency Hardening (V7)
-- =============================================================================

ALTER TABLE assessments
    ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 0;
