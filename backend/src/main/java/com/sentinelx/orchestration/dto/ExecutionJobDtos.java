package com.sentinelx.orchestration.dto;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Contracts for execution jobs, self-hosted agent job leases, and collected QA evidence artifacts.
 */
public final class ExecutionJobDtos {

    private ExecutionJobDtos() {
    }

    public record JourneyStepPayload(
            @NotBlank @Size(max = 32) String action,
            @Size(max = 256) String selector,
            @Size(max = 1024) String value,
            @Size(max = 512) String expectedText) {
    }

    public record SubmitExecutionJobRequest(
            @Size(max = 48) String jobType,
            @Size(max = 32) String executionTarget,
            @Size(max = 64) String agentKey,
            @Size(max = 16) String priority,
            @Min(10) @Max(600) Integer timeoutSeconds,
            @Min(0) @Max(3) Integer maxRetries,
            @Size(max = 24) String uiEngine,
            Boolean captureScreenshot,
            Boolean enableBrowserCapture,
            Boolean captureTrace,
            Boolean executeMultiStepJourney,
            @Min(50) @Max(30000) Long p95BudgetMs,
            @Size(max = 512) String openApiSpecUrl,
            Boolean runApiMutations,
            List<JourneyStepPayload> journeySteps) {
    }

    public record ExecutionJobSummary(
            Long id,
            String jobKey,
            String projectKey,
            String assessmentKey,
            String jobType,
            String executionTarget,
            String assignedAgentKey,
            String status,
            String priority,
            int attemptCount,
            int maxRetries,
            int timeoutSeconds,
            String failureReason,
            Map<String, Object> sandboxPolicy,
            Map<String, Object> resultSummary,
            Instant queuedAt,
            Instant leasedAt,
            Instant startedAt,
            Instant completedAt) {
    }

    public record QaEvidenceArtifactSummary(
            Long id,
            String artifactType,
            String fileName,
            String contentType,
            long byteSize,
            String sha256Digest,
            String storageBackend,
            String downloadUrl,
            Instant createdAt) {
    }

    public record AgentLeasedJobPayload(
            ExecutionJobSummary job,
            String leaseToken,
            String targetUrl,
            List<String> authorizedTargets,
            Map<String, Object> sandboxPolicy) {
    }

    public record AgentJobCheckPayload(
            @NotBlank @Size(max = 64) String caseKey,
            @Size(max = 255) String title,
            @Size(max = 32) String suiteType,
            @Size(max = 8) String priority,
            @NotBlank @Size(max = 24) String status,
            long durationMs,
            @Size(max = 128) String browserOrClient,
            @Size(max = 2000) String failureReason) {
    }

    public record AgentJobArtifactPayload(
            @NotBlank @Size(max = 48) String artifactType,
            @NotBlank @Size(max = 255) String fileName,
            @Size(max = 120) String contentType,
            String inlineText) {
    }

    public record AgentJobResultRequest(
            @NotBlank @Size(max = 256) String leaseToken,
            @NotBlank @Size(max = 24) String status,
            @Size(max = 48) String executionMode,
            @Size(max = 128) String containerName,
            Boolean destroyed,
            long durationMs,
            @Size(max = 2000) String failureReason,
            List<AgentJobCheckPayload> checks,
            List<AgentJobArtifactPayload> artifacts,
            Map<String, Object> summary) {
    }
}
