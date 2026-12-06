package com.sentinelx.qa.regression;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;

/**
 * Parameters for executing an automated QA assessment sweep across UI, API, and quality probes.
 */
public record QaCategoryRunSpec(
        String assessmentKey,
        String targetUrl,
        List<String> categories,
        Path screenshotDirectory,
        long p95LatencyBudgetMs,
        String mode,
        boolean captureScreenshot,
        String parentAssessmentKey,
        boolean captureTrace,
        boolean executeMultiStepJourney,
        Map<String, String> parentCheckStatuses) {

    public QaCategoryRunSpec(
            String assessmentKey,
            String targetUrl,
            List<String> categories,
            Path screenshotDirectory,
            long p95LatencyBudgetMs) {
        this(assessmentKey, targetUrl, categories, screenshotDirectory, p95LatencyBudgetMs,
                "FULL", true, null, false, false, Map.of());
    }

    public QaCategoryRunSpec(
            String assessmentKey,
            String targetUrl,
            List<String> categories,
            Path screenshotDirectory,
            long p95LatencyBudgetMs,
            String mode,
            boolean captureScreenshot,
            String parentAssessmentKey) {
        this(assessmentKey, targetUrl, categories, screenshotDirectory, p95LatencyBudgetMs,
                mode, captureScreenshot, parentAssessmentKey, false, false, Map.of());
    }

    public QaCategoryRunSpec withExecutionOptions(
            boolean traceEnabled,
            boolean multiStepEnabled,
            Map<String, String> baselineStatuses) {
        return new QaCategoryRunSpec(
                assessmentKey,
                targetUrl,
                categories,
                screenshotDirectory,
                p95LatencyBudgetMs,
                mode,
                captureScreenshot,
                parentAssessmentKey,
                traceEnabled,
                multiStepEnabled,
                baselineStatuses == null ? Map.of() : Map.copyOf(baselineStatuses));
    }
}
