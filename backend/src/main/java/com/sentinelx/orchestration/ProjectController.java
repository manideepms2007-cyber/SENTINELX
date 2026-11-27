package com.sentinelx.orchestration;

import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.common.ApiResponse;
import com.sentinelx.orchestration.dto.ScopeDtos.AllowlistResponse;
import com.sentinelx.orchestration.dto.ScopeDtos.AssetSummary;
import com.sentinelx.orchestration.dto.ScopeDtos.AuthorizeAssetRequest;
import com.sentinelx.orchestration.dto.ScopeDtos.CreateProjectRequest;
import com.sentinelx.orchestration.dto.ScopeDtos.ProjectSummary;
import com.sentinelx.orchestration.dto.ScopeDtos.RegisterAssetRequest;
import com.sentinelx.orchestration.dto.ScopeDtos.ScopeValidationRequest;
import com.sentinelx.orchestration.dto.ScopeDtos.ScopeValidationResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Exposes RBAC-guarded project governance, asset authorization, and scope validation APIs.
 */
@RestController
@RequestMapping("/api/v1")
public class ProjectController {

    private final ProjectGovernanceService projectGovernanceService;
    private final TargetScopeService targetScopeService;

    public ProjectController(
            ProjectGovernanceService projectGovernanceService,
            TargetScopeService targetScopeService) {
        this.projectGovernanceService = projectGovernanceService;
        this.targetScopeService = targetScopeService;
    }

    @GetMapping("/projects")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST', 'QA_ENGINEER', 'VIEWER')")
    public ApiResponse<List<ProjectSummary>> listProjects() {
        return ApiResponse.ok(projectGovernanceService.listProjects());
    }

    @GetMapping("/projects/{projectKey}")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST', 'QA_ENGINEER', 'VIEWER')")
    public ApiResponse<ProjectSummary> getProject(@PathVariable String projectKey) {
        return ApiResponse.ok(projectGovernanceService.getProject(projectKey));
    }

    @PostMapping("/projects")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST', 'QA_ENGINEER')")
    public ResponseEntity<ApiResponse<ProjectSummary>> createProject(
            @Valid @RequestBody CreateProjectRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        ProjectSummary created = projectGovernanceService.createProject(
                request, principal, servletRequest.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok(created));
    }

    @GetMapping("/projects/{projectKey}/assets")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST', 'QA_ENGINEER', 'VIEWER')")
    public ApiResponse<List<AssetSummary>> listAssets(@PathVariable String projectKey) {
        return ApiResponse.ok(projectGovernanceService.listProjectAssets(projectKey));
    }

    @PostMapping("/projects/{projectKey}/assets")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST', 'QA_ENGINEER')")
    public ResponseEntity<ApiResponse<AssetSummary>> registerAsset(
            @PathVariable String projectKey,
            @Valid @RequestBody RegisterAssetRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        AssetSummary created = projectGovernanceService.registerAsset(
                projectKey, request, principal, servletRequest.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok(created));
    }

    @PostMapping("/projects/{projectKey}/assets/{assetId}/authorize")
    @PreAuthorize("hasRole('ADMINISTRATOR')")
    public ApiResponse<AssetSummary> authorizeAsset(
            @PathVariable String projectKey,
            @PathVariable Long assetId,
            @Valid @RequestBody AuthorizeAssetRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(projectGovernanceService.authorizeAsset(
                projectKey, assetId, request.authorizationRef(), principal, servletRequest.getRemoteAddr()));
    }

    @PostMapping("/projects/{projectKey}/assets/{assetId}/revoke")
    @PreAuthorize("hasRole('ADMINISTRATOR')")
    public ApiResponse<AssetSummary> revokeAsset(
            @PathVariable String projectKey,
            @PathVariable Long assetId,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(projectGovernanceService.revokeAssetAuthorization(
                projectKey, assetId, principal, servletRequest.getRemoteAddr()));
    }

    @GetMapping("/projects/{projectKey}/allowlist")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST', 'QA_ENGINEER', 'VIEWER')")
    public ApiResponse<AllowlistResponse> getAllowlist(@PathVariable String projectKey) {
        return ApiResponse.ok(projectGovernanceService.getProjectAllowlist(projectKey));
    }

    @PostMapping("/projects/{projectKey}/scope/validate")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST', 'QA_ENGINEER')")
    public ApiResponse<ScopeValidationResponse> validateProjectScope(
            @PathVariable String projectKey,
            @Valid @RequestBody ScopeValidationRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(targetScopeService.assertAuthorized(
                request.targetUrl(), projectKey, principal, servletRequest.getRemoteAddr()));
    }

    @PostMapping("/scope/validate")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST', 'QA_ENGINEER')")
    public ApiResponse<ScopeValidationResponse> validateGlobalScope(
            @Valid @RequestBody ScopeValidationRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(targetScopeService.assertAuthorized(
                request.targetUrl(), request.projectKey(), principal, servletRequest.getRemoteAddr()));
    }
}
