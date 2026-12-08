package com.sentinelx.qa.regression;

/**
 * Single executed QA test case mapped to SENTINELX test_cases and test_executions schemas.
 */
public record QaExecutedCheck(
        String caseKey,
        String title,
        String suiteType,
        String priority,
        String status,
        long durationMs,
        String clientName,
        String failureReason,
        String screenshotPath,
        String tracePath,
        String failureCategory,
        int healedLocatorCount,
        String healingSummary,
        String domDigest) {

    public QaExecutedCheck(
            String caseKey,
            String title,
            String suiteType,
            String priority,
            String status,
            long durationMs,
            String clientName,
            String failureReason,
            String screenshotPath,
            String tracePath) {
        this(caseKey, title, suiteType, priority, status, durationMs, clientName,
                failureReason, screenshotPath, tracePath, "NONE", 0, null, null);
    }

    public QaExecutedCheck(
            String caseKey,
            String title,
            String suiteType,
            String priority,
            String status,
            long durationMs,
            String clientName,
            String failureReason,
            String screenshotPath) {
        this(caseKey, title, suiteType, priority, status, durationMs, clientName,
                failureReason, screenshotPath, null, "NONE", 0, null, null);
    }
}
