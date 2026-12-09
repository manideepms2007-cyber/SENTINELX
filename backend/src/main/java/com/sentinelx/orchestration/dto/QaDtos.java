package com.sentinelx.orchestration.dto;

import com.sentinelx.orchestration.dto.AssessmentDtos.AssessmentSummary;
import com.sentinelx.orchestration.dto.ExecutionJobDtos.JourneyStepPayload;
import com.sentinelx.orchestration.dto.ExecutionJobDtos.QaEvidenceArtifactSummary;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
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
            Boolean executeMultiStepJourney,
            @Size(max = 24) String uiEngine,
            @Size(max = 512) String openApiSpecUrl,
            Boolean runApiMutations,
            List<JourneyStepPayload> journeySteps) {

        public ExecuteQaRequest(
                Long p95BudgetMs,
                Boolean captureScreenshot,
                Boolean enableBrowserCapture,
                Boolean captureTrace,
                Boolean executeMultiStepJourney) {
            this(p95BudgetMs, captureScreenshot, enableBrowserCapture, captureTrace,
                    executeMultiStepJourney, null, null, null, null);
        }

        public ExecuteQaRequest(
                Long p95BudgetMs,
                Boolean captureScreenshot,
                Boolean enableBrowserCapture) {
            this(p95BudgetMs, captureScreenshot, enableBrowserCapture, null, null,
                    null, null, null, null);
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
            String traceUrl,
            String failureCategory,
            int healedLocatorCount,
            String healingSummary,
            String domDigest) {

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
                Instant executedAt,
                String tracePath,
                String traceUrl) {
            this(id, caseKey, title, suiteType, priority, executionBatchId, status,
                    durationMs, browserOrClient, failureReason, screenshotPath, screenshotUrl,
                    executedAt, tracePath, traceUrl, null, 0, null, null);
        }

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
                    executedAt, null, null, null, 0, null, null);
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
            Integer accessibilityScore,
            List<TestExecutionSummary> executions,
            List<BugReportSummary> bugs,
            List<QaEvidenceArtifactSummary> artifacts,
            String jobKey) {

        public QaAssessmentResultResponse(
                AssessmentSummary assessment,
                int passedCount,
                int failedCount,
                int skippedCount,
                long totalDurationMs,
                long p95LatencyMs,
                Integer accessibilityScore,
                List<TestExecutionSummary> executions,
                List<BugReportSummary> bugs) {
            this(assessment, passedCount, failedCount, skippedCount, totalDurationMs,
                    p95LatencyMs, accessibilityScore, executions, bugs, List.of(), null);
        }
    }
}
