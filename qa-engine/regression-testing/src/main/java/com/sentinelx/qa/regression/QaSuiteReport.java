package com.sentinelx.qa.regression;

import java.util.List;

/**
 * Full QA execution report summarizing check results, telemetry metrics, evidence artifacts, and defects.
 */
public record QaSuiteReport(
        String assessmentKey,
        String targetUrl,
        int passedCount,
        int failedCount,
        long totalDurationMs,
        long p95LatencyMs,
        Integer accessibilityScore,
        List<QaExecutedCheck> checks,
        List<QaDefectFinding> defects,
        List<QaCollectedArtifact> artifacts,
        String openApiMutationReportJson) {

    public QaSuiteReport(
            String assessmentKey,
            String targetUrl,
            int passedCount,
            int failedCount,
            long totalDurationMs,
            long p95LatencyMs,
            Integer accessibilityScore,
            List<QaExecutedCheck> checks,
            List<QaDefectFinding> defects) {
        this(assessmentKey, targetUrl, passedCount, failedCount, totalDurationMs,
                p95LatencyMs, accessibilityScore, checks, defects, List.of(), null);
    }

    public int skippedCount() {
        return (int) checks.stream().filter(c -> "SKIPPED".equals(c.status())).count();
    }
}
