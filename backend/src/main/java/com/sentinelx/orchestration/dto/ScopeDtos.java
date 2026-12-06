package com.sentinelx.orchestration.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;

/**
 * Request and response DTOs for projects, asset onboarding, verification, and scope validation.
 */
public final class ScopeDtos {

    private ScopeDtos() {
    }

    public record CreateProjectRequest(
            @NotBlank
            @Size(min = 2, max = 40)
            @Pattern(regexp = "^[A-Z0-9_-]+$", message = "must be uppercase letters, digits, underscores, or hyphens")
            String projectKey,
            @NotBlank @Size(min = 2, max = 140) String name,
            @Size(max = 2000) String description,
            @Pattern(regexp = "^(LAB|STAGING|SANDBOX|DEV)$", message = "must be LAB, STAGING, SANDBOX, or DEV")
            String environment,
            @Size(max = 64) String organizationSlug) {

        public CreateProjectRequest(String projectKey, String name, String description, String environment) {
            this(projectKey, name, description, environment, null);
        }
    }

    public record ProjectSummary(
            Long id,
            String projectKey,
            String organizationSlug,
            String name,
            String description,
            String environment,
            String status,
            String ownerUsername,
            Instant createdAt) {
    }

    public record RegisterAssetRequest(
            @NotBlank @Size(min = 2, max = 140) String name,
            @NotBlank
            @Pattern(
                    regexp = "^(WEB_APP|REST_API|HOST|CONTAINER_IMAGE|REPOSITORY)$",
                    message = "invalid assetType")
            String assetType,
            @NotBlank @Size(min = 2, max = 255) String baseUrlOrHost,
            @Pattern(regexp = "^(CRITICAL|HIGH|MEDIUM|LOW)$", message = "invalid criticality")
            String criticality,
            @Size(max = 512) String repositoryUrl,
            @Pattern(
                    regexp = "^(ADMIN_APPROVAL|HTTP_WELL_KNOWN|DNS_TXT|GITHUB_APP|AGENT_TOKEN|LOCAL_LAB)$",
                    message = "invalid verificationMethod")
            String verificationMethod,
            @Size(max = 64) String agentId) {

        public RegisterAssetRequest(String name, String assetType, String baseUrlOrHost, String criticality) {
            this(name, assetType, baseUrlOrHost, criticality, null, null, null);
        }
    }

    public record AuthorizeAssetRequest(
            @NotBlank @Size(min = 3, max = 160) String authorizationRef) {
    }

    public record VerificationChallengeRequest(
            @NotBlank
            @Pattern(
                    regexp = "^(HTTP_WELL_KNOWN|DNS_TXT|GITHUB_APP|AGENT_TOKEN|LOCAL_LAB)$",
                    message = "invalid self-service verificationMethod")
            String verificationMethod) {
    }

    public record VerificationChallengeResponse(
            Long assetId,
            String projectKey,
            String verificationMethod,
            String verificationToken,
            String instructions) {
    }

    public record VerifyAssetOwnershipRequest(
            @NotBlank @Size(min = 8, max = 128) String verificationToken) {
    }

    public record AssetSummary(
            Long id,
            String projectKey,
            String name,
            String assetType,
            String baseUrlOrHost,
            boolean authorized,
            String authorizationRef,
            String authorizedByUsername,
            Instant authorizedAt,
            String criticality,
            String repositoryUrl,
            String verificationMethod,
            String verificationToken,
            Instant verifiedAt,
            String agentId,
            Instant createdAt) {
    }

    public record ScopeValidationRequest(
            @NotBlank @Size(min = 4, max = 512) String targetUrl,
            @Size(max = 40) String projectKey) {
    }

    public record ScopeValidationResponse(
            String targetUrl,
            String projectKey,
            boolean authorized,
            String host,
            Long matchedAssetId,
            String authorizationRef,
            String reason) {
    }

    public record AllowlistResponse(
            String projectKey,
            List<String> authorizedTargets,
            boolean strictModeEnabled) {
    }

    public record TargetDiscoveryRequest(
            @NotBlank @Size(min = 4, max = 512) String targetUrl,
            Boolean hasRepositoryUrl) {
    }

    public record TargetDiscoverySummary(
            String projectKey,
            Long assetId,
            String targetUrl,
            boolean reachable,
            int httpStatus,
            String pageTitle,
            List<String> detectedStack,
            List<String> discoveredRoutes,
            List<String> apiEndpoints,
            int formCount,
            boolean authDetected,
            List<String> authSignals,
            String recommendedMode,
            List<String> recommendedCategories,
            List<String> limitations) {
    }
}

