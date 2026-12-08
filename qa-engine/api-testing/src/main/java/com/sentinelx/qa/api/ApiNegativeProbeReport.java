package com.sentinelx.qa.api;

import java.util.List;

/**
 * Aggregated result of negative/boundary fuzzing against scoped API endpoints.
 */
public record ApiNegativeProbeReport(
        String targetUrl,
        int probesExecuted,
        int unhandled5xxCount,
        int exceptionDisclosureCount,
        long durationMs,
        boolean passed,
        List<String> findings,
        String summary) {
}
