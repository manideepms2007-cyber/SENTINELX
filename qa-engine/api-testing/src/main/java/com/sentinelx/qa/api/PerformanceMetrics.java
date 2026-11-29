package com.sentinelx.qa.api;

/**
 * Aggregated response-time metrics across scoped HTTP performance samples.
 */
public record PerformanceMetrics(
        String targetUrl,
        int sampleCount,
        long minMs,
        double avgMs,
        long p95Ms,
        long maxMs,
        boolean passedThreshold,
        long thresholdMs,
        String failureReason) {
}
