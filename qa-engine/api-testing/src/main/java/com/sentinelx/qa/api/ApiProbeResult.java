package com.sentinelx.qa.api;

import java.util.Map;

/**
 * Result of a scoped automated REST API probe.
 */
public record ApiProbeResult(
        String url,
        String method,
        int statusCode,
        long durationMs,
        int responseBytes,
        String contentType,
        boolean passed,
        String failureReason,
        Map<String, String> responseHeaders) {
}
