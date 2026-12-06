package com.sentinelx.orchestration.dto;

import com.sentinelx.orchestration.dto.AssessmentDtos.AssessmentSummary;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import java.time.Instant;
import java.util.List;

/**
 * Request and response DTOs for automated QA execution, evidence screenshots, and defect logging.
 */
public final class QaDtos {

    private QaDtos() {
    }

    public record ExecuteQaRequest(
            @Min(50) @Max(30000) Long p95BudgetMs,
            Boolean captureScreenshot,
            Boolean enableBrowserCapture,
            Boolean captureTrace,
            Boolean executeMultiStepJourney) {

        public ExecuteQaRequest(
                Long p95BudgetMs,
                Boolean captureScreenshot,
                Boolean enableBrowserCapture) {
            this(p95BudgetMs, captureScreenshot, enableBrowserCapture, null, null);
        }
    }

    public record TestExecutionSummary(
            Long id,
            String caseKey,
            String title,
            String suiteType,
            String priority,
            String executionBatchId,
            String status,
            long durationMs,
            String browserOrClient,
            String failureReason,
            String screenshotPath,
            String screenshotUrl,
            Instant executedAt,
            String tracePath,
            String traceUrl) {

        public TestExecutionSummary(
                Long id,
                String caseKey,
                String title,
                String suiteType,
                String priority,
                String executionBatchId,
                String status,
                long durationMs,
                String browserOrClient,
                String failureReason,
                String screenshotPath,
                String screenshotUrl,
                Instant executedAt) {
            this(id, caseKey, title, suiteType, priority, executionBatchId, status,
                    durationMs, browserOrClient, failureReason, screenshotPath, screenshotUrl,
                    executedAt, null, null);
        }
    }

    public record BugReportSummary(
            Long id,
            String bugKey,
            String projectKey,
            Long testExecutionId,
            String caseKey,
            String title,
            String description,
            String severity,
            String status,
            String reportedByUsername,
            Instant createdAt,
            Instant updatedAt) {
    }

    public record UpdateBugStatusRequest(
            @NotBlank
            @Pattern(
                    regexp = "^(OPEN|IN_PROGRESS|VERIFIED|CLOSED)$",
                    message = "status must be OPEN, IN_PROGRESS, VERIFIED, or CLOSED")
            String status) {
    }

    public record QaAssessmentResultResponse(
            AssessmentSummary assessment,
            int passedCount,
            int failedCount,
            int skippedCount,
            long totalDurationMs,
            long p95LatencyMs,
            int accessibilityScore,
            List<TestExecutionSummary> executions,
            List<BugReportSummary> bugs) {
    }
}
