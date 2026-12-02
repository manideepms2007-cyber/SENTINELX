package com.sentinelx.qa.regression;

import java.util.List;

/**
 * Full Phase 4 execution report summarizing check results, telemetry metrics, and defects.
 */
public record QaSuiteReport(
        String assessmentKey,
        String targetUrl,
        int passedCount,
        int failedCount,
        long totalDurationMs,
        long p95LatencyMs,
        int accessibilityScore,
        List<QaExecutedCheck> checks,
        List<QaDefectFinding> defects) {

    public int skippedCount() {
        return (int) checks.stream().filter(c -> "SKIPPED".equals(c.status())).count();
    }
}
