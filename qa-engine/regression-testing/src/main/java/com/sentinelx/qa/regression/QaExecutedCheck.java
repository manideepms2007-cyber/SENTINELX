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
        String tracePath) {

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
        this(caseKey, title, suiteType, priority, status, durationMs, clientName, failureReason, screenshotPath, null);
    }
}
