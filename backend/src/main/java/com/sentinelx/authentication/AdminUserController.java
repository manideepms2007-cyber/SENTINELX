package com.sentinelx.authentication;

import com.sentinelx.authentication.dto.AuthDtos.AdminCreateUserRequest;
import com.sentinelx.authentication.dto.AuthDtos.AuditLogSummary;
import com.sentinelx.authentication.dto.AuthDtos.UpdateUserRoleRequest;
import com.sentinelx.authentication.dto.AuthDtos.UpdateUserStatusRequest;
import com.sentinelx.authentication.dto.AuthDtos.UserSummary;
import com.sentinelx.common.ApiResponse;
import com.sentinelx.persistence.repository.AuditLogRepository;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * RBAC-protected administrative user management and security audit trail endpoints.
 */
@RestController
@RequestMapping("/api/v1")
public class AdminUserController {

    private final AuthService authService;
    private final AuditLogRepository auditLogRepository;

    public AdminUserController(AuthService authService, AuditLogRepository auditLogRepository) {
        this.authService = authService;
        this.auditLogRepository = auditLogRepository;
    }

    @GetMapping("/admin/users")
    @PreAuthorize("hasRole('ADMINISTRATOR')")
    public ApiResponse<List<UserSummary>> listUsers() {
        return ApiResponse.ok(authService.listAllUsers());
    }

    @PostMapping("/admin/users")
    @PreAuthorize("hasRole('ADMINISTRATOR')")
    public ResponseEntity<ApiResponse<UserSummary>> createUser(
            @Valid @RequestBody AdminCreateUserRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        UserSummary summary = authService.createUserByAdmin(
                request, principal, servletRequest.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok(summary));
    }

    @PatchMapping("/admin/users/{userId}/status")
    @PreAuthorize("hasRole('ADMINISTRATOR')")
    public ApiResponse<UserSummary> updateStatus(
            @PathVariable Long userId,
            @Valid @RequestBody UpdateUserStatusRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(authService.updateUserStatus(
                userId, request.enabled(), request.unlock(), principal, servletRequest.getRemoteAddr()));
    }

    @PatchMapping("/admin/users/{userId}/role")
    @PreAuthorize("hasRole('ADMINISTRATOR')")
    public ApiResponse<UserSummary> updateRole(
            @PathVariable Long userId,
            @Valid @RequestBody UpdateUserRoleRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(authService.updateUserRole(
                userId, request.role(), principal, servletRequest.getRemoteAddr()));
    }

    @GetMapping("/audit-logs")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public ApiResponse<List<AuditLogSummary>> listAuditLogs(
            @RequestParam(required = false) String action) {
        var logs = (action != null && !action.isBlank())
                ? auditLogRepository.findTop100ByActionOrderByCreatedAtDesc(action.trim())
                : auditLogRepository.findTop100ByOrderByCreatedAtDesc();
        List<AuditLogSummary> summaries = logs.stream()
                .map(log -> new AuditLogSummary(
                        log.getId(),
                        log.getActorUsername(),
                        log.getAction(),
                        log.getResourceType(),
                        log.getResourceId(),
                        log.getOutcome(),
                        log.getIpAddress(),
                        log.getCorrelationId(),
                        log.getDetailsJson(),
                        log.getCreatedAt()))
                .toList();
        return ApiResponse.ok(summaries);
    }
}
