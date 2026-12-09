-- =============================================================================
-- SENTINELX - Nullable Faithfulness Score for Non-Evaluated / Clean RCA (V11)
-- =============================================================================

ALTER TABLE ai_rca_reports
    ALTER COLUMN faithfulness_score DROP NOT NULL,
    ALTER COLUMN faithfulness_score DROP DEFAULT;
