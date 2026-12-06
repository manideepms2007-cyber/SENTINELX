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
import com.sentinelx.orchestration.dto.ScopeDtos.TargetDiscoveryRequest;
import com.sentinelx.orchestration.dto.ScopeDtos.TargetDiscoverySummary;
import com.sentinelx.orchestration.dto.ScopeDtos.VerificationChallengeRequest;
import com.sentinelx.orchestration.dto.ScopeDtos.VerificationChallengeResponse;
import com.sentinelx.orchestration.dto.ScopeDtos.VerifyAssetOwnershipRequest;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Exposes tenant-isolated project governance, self-service verification, admin approval, and scope APIs.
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
    public ApiResponse<List<ProjectSummary>> listProjects(
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(projectGovernanceService.listProjects(principal));
    }

    @GetMapping("/orgs/{slug}/projects")
    public ApiResponse<List<ProjectSummary>> listOrgProjects(
            @PathVariable String slug,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(projectGovernanceService.listOrganizationProjects(slug, principal));
    }

    @GetMapping("/projects/{projectKey}")
    public ApiResponse<ProjectSummary> getProject(
            @PathVariable String projectKey,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(projectGovernanceService.getProject(projectKey, principal));
    }

    @PostMapping("/projects")
    public ResponseEntity<ApiResponse<ProjectSummary>> createProject(
            @Valid @RequestBody CreateProjectRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        ProjectSummary created = projectGovernanceService.createProject(
                request, principal, servletRequest.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok(created));
    }

    @PostMapping("/orgs/{slug}/projects")
    public ResponseEntity<ApiResponse<ProjectSummary>> createOrgProject(
            @PathVariable String slug,
            @Valid @RequestBody CreateProjectRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        ProjectSummary created = projectGovernanceService.createProject(
                slug, request, principal, servletRequest.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok(created));
    }

    @GetMapping("/projects/{projectKey}/assets")
    public ApiResponse<List<AssetSummary>> listAssets(
            @PathVariable String projectKey,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(projectGovernanceService.listProjectAssets(projectKey, principal));
    }

    @PostMapping("/projects/{projectKey}/assets")
    public ResponseEntity<ApiResponse<AssetSummary>> registerAsset(
            @PathVariable String projectKey,
            @Valid @RequestBody RegisterAssetRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        AssetSummary created = projectGovernanceService.registerAsset(
                projectKey, request, principal, servletRequest.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok(created));
    }

    @PostMapping("/projects/{projectKey}/assets/{assetId}/verification-challenge")
    public ApiResponse<VerificationChallengeResponse> requestVerificationChallenge(
            @PathVariable String projectKey,
            @PathVariable Long assetId,
            @Valid @RequestBody VerificationChallengeRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(projectGovernanceService.requestVerificationChallenge(
                projectKey, assetId, request, principal, servletRequest.getRemoteAddr()));
    }

    @PostMapping("/projects/{projectKey}/assets/{assetId}/verify")
    public ApiResponse<AssetSummary> verifyAssetOwnership(
            @PathVariable String projectKey,
            @PathVariable Long assetId,
            @Valid @RequestBody VerifyAssetOwnershipRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(projectGovernanceService.verifyAssetOwnership(
                projectKey, assetId, request, principal, servletRequest.getRemoteAddr()));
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
    public ApiResponse<AllowlistResponse> getAllowlist(
            @PathVariable String projectKey,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(projectGovernanceService.getProjectAllowlist(projectKey, principal));
    }

    @PostMapping("/projects/{projectKey}/scope/validate")
    public ApiResponse<ScopeValidationResponse> validateProjectScope(
            @PathVariable String projectKey,
            @Valid @RequestBody ScopeValidationRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(projectGovernanceService.validateProjectScope(
                projectKey, request.targetUrl(), principal, servletRequest.getRemoteAddr()));
    }

    @PostMapping("/scope/validate")
    public ApiResponse<ScopeValidationResponse> validateGlobalScope(
            @Valid @RequestBody ScopeValidationRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        if (request.projectKey() != null && !request.projectKey().isBlank()) {
            return ApiResponse.ok(projectGovernanceService.validateProjectScope(
                    request.projectKey(), request.targetUrl(), principal, servletRequest.getRemoteAddr()));
        }
        if (principal != null && principal.isApiKeyAuthenticated() && !principal.hasApiKeyScope("SCOPE_WRITE")) {
            throw new AccessDeniedException("API key lacks required scope: SCOPE_WRITE");
        }
        return ApiResponse.ok(targetScopeService.assertAuthorized(
                request.targetUrl(), null, principal, servletRequest.getRemoteAddr()));
    }

    @PostMapping("/projects/{projectKey}/discover-preview")
    public ApiResponse<TargetDiscoverySummary> discoverPreview(
            @PathVariable String projectKey,
            @Valid @RequestBody TargetDiscoveryRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(projectGovernanceService.discoverPreviewStack(
                projectKey,
                request.targetUrl(),
                Boolean.TRUE.equals(request.hasRepositoryUrl()),
                principal,
                servletRequest.getRemoteAddr()));
    }

    @PostMapping("/projects/{projectKey}/assets/{assetId}/discover")
    public ApiResponse<TargetDiscoverySummary> discoverAsset(
            @PathVariable String projectKey,
            @PathVariable Long assetId,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(projectGovernanceService.discoverAssetStack(
                projectKey, assetId, principal, servletRequest.getRemoteAddr()));
    }
}

