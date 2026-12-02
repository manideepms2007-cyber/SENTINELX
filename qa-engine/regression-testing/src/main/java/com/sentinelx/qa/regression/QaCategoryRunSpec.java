package com.sentinelx.qa.regression;

import java.nio.file.Path;
import java.util.List;

/**
 * Parameters for executing a Phase 4 QA assessment sweep across UI, API, and quality probes.
 */
public record QaCategoryRunSpec(
        String assessmentKey,
        String targetUrl,
        List<String> categories,
        Path screenshotDirectory,
        long p95LatencyBudgetMs,
        String mode,
        boolean captureScreenshot,
        String parentAssessmentKey) {

    public QaCategoryRunSpec(
            String assessmentKey,
            String targetUrl,
            List<String> categories,
            Path screenshotDirectory,
            long p95LatencyBudgetMs) {
        this(assessmentKey, targetUrl, categories, screenshotDirectory, p95LatencyBudgetMs, "FULL", true, null);
    }
}
