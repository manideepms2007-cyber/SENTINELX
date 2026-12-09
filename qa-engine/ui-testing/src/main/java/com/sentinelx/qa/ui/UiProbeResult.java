package com.sentinelx.qa.ui;

import java.util.List;

/**
 * Outcome of a scoped UI and compatibility execution across Playwright, Selenium, or HTTP HTML probe mode.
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
        String tracePath,
        String failureCategory,
        List<HealedLocatorEvent> healedLocators,
        String domStructureDigest,
        String ariaSnapshotSummary,
        List<String> networkFailures,
        String harPath,
        List<String> stepOutcomes,
        String logPath) {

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
            String failureReason,
            String tracePath,
            String failureCategory,
            List<HealedLocatorEvent> healedLocators,
            String domStructureDigest,
            String ariaSnapshotSummary) {
        this(url, browserEngine, pageTitle, httpStatus, durationMs, passed, interactiveElementCount,
                consoleErrorCount, screenshotPath, accessibilityAudit, consoleErrors, failureReason, tracePath,
                failureCategory, healedLocators, domStructureDigest, ariaSnapshotSummary,
                List.of(), null, List.of(), null);
    }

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
            String failureReason,
            String tracePath) {
        this(url, browserEngine, pageTitle, httpStatus, durationMs, passed, interactiveElementCount,
                consoleErrorCount, screenshotPath, accessibilityAudit, consoleErrors, failureReason, tracePath,
                UiFailureCategory.NONE, List.of(), null, null);
    }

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
                consoleErrorCount, screenshotPath, accessibilityAudit, consoleErrors, failureReason, null,
                UiFailureCategory.NONE, List.of(), null, null);
    }
}
