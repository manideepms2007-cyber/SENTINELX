package com.sentinelx.qa.ui;

import java.util.List;

/**
 * Outcome of a scoped UI and compatibility execution across Playwright or HTTP DOM fallback.
 */
public record UiProbeResult(
        String url,
        String browserEngine,
        String pageTitle,
        int httpStatus,
        long durationMs,
        boolean passed,
        int interactiveElementCount,
        int consoleErrorCount,
        String screenshotPath,
        AccessibilityAuditResult accessibilityAudit,
        List<String> consoleErrors,
        String failureReason,
        String tracePath) {

    public UiProbeResult(
            String url,
            String browserEngine,
            String pageTitle,
            int httpStatus,
            long durationMs,
            boolean passed,
            int interactiveElementCount,
            int consoleErrorCount,
            String screenshotPath,
            AccessibilityAuditResult accessibilityAudit,
            List<String> consoleErrors,
            String failureReason) {
        this(url, browserEngine, pageTitle, httpStatus, durationMs, passed, interactiveElementCount,
                consoleErrorCount, screenshotPath, accessibilityAudit, consoleErrors, failureReason, null);
    }
}
