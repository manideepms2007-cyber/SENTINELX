package com.sentinelx.orchestration.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;

/**
 * Request and response DTOs for projects, asset allowlists, and target scope validation.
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
            String environment) {
    }

    public record ProjectSummary(
            Long id,
            String projectKey,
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
            String criticality) {
    }

    public record AuthorizeAssetRequest(
            @NotBlank @Size(min = 3, max = 160) String authorizationRef) {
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
}
