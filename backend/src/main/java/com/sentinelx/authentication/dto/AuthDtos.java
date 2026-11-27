package com.sentinelx.authentication.dto;

import com.sentinelx.authentication.RoleType;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.time.Instant;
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
}
