package com.sentinelx.qa.regression;

/**
 * Defect candidate extracted from failed QA checks and mapped to bug_reports.
 */
public record QaDefectFinding(
        String title,
        String description,
        String severity,
        String category,
        String caseKey) {
}
