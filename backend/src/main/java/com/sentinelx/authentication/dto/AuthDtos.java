package com.sentinelx.authentication.dto;

import com.sentinelx.authentication.RoleType;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Request and response DTOs for SentinelX authentication, RBAC governance, and audit endpoints.
 */
public final class AuthDtos {

    private AuthDtos() {
    }

    public record LoginRequest(
            @NotBlank @Size(max = 64) String username,
            @NotBlank @Size(min = 8, max = 128) String password) {
    }

    public record RegisterRequest(
            @NotBlank
            @Size(min = 3, max = 64)
            @Pattern(regexp = "^[a-zA-Z0-9._-]+$", message = "username contains invalid characters")
            String username,
            @NotBlank @Email @Size(max = 160) String email,
            @NotBlank @Size(min = 8, max = 128) String password,
            @NotBlank @Size(min = 2, max = 120) String fullName) {
    }

    public record RefreshRequest(@NotBlank String refreshToken) {
    }

    public record LogoutRequest(String refreshToken) {
    }

    public record AdminCreateUserRequest(
            @NotBlank
            @Size(min = 3, max = 64)
            @Pattern(regexp = "^[a-zA-Z0-9._-]+$", message = "username contains invalid characters")
            String username,
            @NotBlank @Email @Size(max = 160) String email,
            @NotBlank @Size(min = 8, max = 128) String password,
            @NotBlank @Size(min = 2, max = 120) String fullName,
            @NotNull RoleType role) {
    }

    public record UpdateUserStatusRequest(boolean enabled, boolean unlock) {
    }

    public record UpdateUserRoleRequest(@NotNull RoleType role) {
    }

    public record UserSummary(
            Long id,
            String username,
            String email,
            String fullName,
            RoleType role,
            boolean enabled,
            int failedLoginAttempts,
            Instant lockedUntil,
            Instant createdAt) {
    }

    public record AuthResponse(
            String tokenType,
            String accessToken,
            Instant accessTokenExpiresAt,
            String refreshToken,
            Instant refreshTokenExpiresAt,
            UserSummary user) {
    }

    public record AuditLogSummary(
            Long id,
            String actorUsername,
            String action,
            String resourceType,
            String resourceId,
            String outcome,
            String ipAddress,
            String correlationId,
            Map<String, Object> details,
            Instant createdAt) {
    }

    public record CreateOrganizationRequest(
            @NotBlank
            @Size(min = 2, max = 80)
            @Pattern(regexp = "^[a-z0-9-]+$", message = "slug must be lowercase alphanumeric or hyphens")
            String slug,
            @NotBlank @Size(min = 2, max = 140) String name,
            @Pattern(regexp = "^(DEVELOPER|TEAM|ENTERPRISE)$", message = "planTier must be DEVELOPER, TEAM, or ENTERPRISE")
            String planTier) {
    }

    public record AddOrgMemberRequest(
            @NotBlank @Size(min = 3, max = 64) String username,
            @NotBlank
            @Pattern(regexp = "^(OWNER|ADMIN|DEVELOPER|VIEWER)$", message = "invalid orgRole")
            String orgRole) {
    }

    public record OrganizationSummary(
            Long id,
            String slug,
            String name,
            String planTier,
            String ownerUsername,
            String callerRole,
            Instant createdAt) {
    }

    public record OrgMemberSummary(
            Long id,
            String username,
            String email,
            String fullName,
            String orgRole,
            Instant joinedAt) {
    }

    public record CreateApiKeyRequest(
            @NotBlank @Size(min = 2, max = 120) String name,
            @Size(max = 40) String projectKey,
            List<@Pattern(regexp = "^(READ|SCOPE_WRITE|ASSESS_RUN)$", message = "invalid API key scope") String> scopes,
            Integer expiresInDays) {
    }

    public record ApiKeySummary(
            Long id,
            String organizationSlug,
            String projectKey,
            String name,
            String keyPrefix,
            List<String> scopes,
            Instant lastUsedAt,
            Instant expiresAt,
            Instant revokedAt,
            String createdByUsername,
            Instant createdAt) {
    }

    public record ApiKeyCreatedResponse(
            ApiKeySummary key,
            String plaintextKey) {
    }
}
