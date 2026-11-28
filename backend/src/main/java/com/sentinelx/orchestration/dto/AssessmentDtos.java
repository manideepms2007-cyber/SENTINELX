package com.sentinelx.orchestration.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Request and response DTOs for unified multi-engine developer testing assessments.
 */
public final class AssessmentDtos {

    public static final List<String> CANONICAL_CATEGORIES = List.of(
            "FUNCTIONAL_QA",
            "UI_TESTING",
            "REGRESSION_TESTING",
            "API_TESTING",
            "PERFORMANCE_TESTING",
            "SECURITY_TESTING",
            "DEPENDENCY_TESTING",
            "CONFIGURATION_TESTING",
            "ACCESSIBILITY_TESTING",
            "COMPATIBILITY_TESTING");

    private AssessmentDtos() {
    }

    public record CreateAssessmentRequest(
            @NotNull Long assetId,
            @NotBlank
            @Pattern(regexp = "^(BLACK_BOX|WHITE_BOX|FULL)$", message = "mode must be BLACK_BOX, WHITE_BOX, or FULL")
            String mode,
            boolean fullAssessment,
            List<String> categories,
            @Pattern(
                    regexp = "^(DASHBOARD|REST_API|CLI|GITHUB_ACTION|WEBHOOK)$",
                    message = "invalid triggerSource")
            String triggerSource) {
    }

    public record AssessmentSummary(
            Long id,
            String assessmentKey,
            String organizationSlug,
            String projectKey,
            Long assetId,
            String assetName,
            String targetUrl,
            String repositoryUrl,
            String mode,
            List<String> categories,
            String status,
            String triggerSource,
            String parentAssessmentKey,
            String triggeredByUsername,
            Map<String, Object> summary,
            Instant startedAt,
            Instant completedAt,
            Instant createdAt) {
    }
}

