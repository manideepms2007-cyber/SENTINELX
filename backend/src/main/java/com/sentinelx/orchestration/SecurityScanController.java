package com.sentinelx.orchestration;

import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.common.ApiResponse;
import com.sentinelx.orchestration.dto.SecurityScanDtos.ExecuteDastScanRequest;
import com.sentinelx.orchestration.dto.SecurityScanDtos.ExecuteSecurityScanRequest;
import com.sentinelx.orchestration.dto.SecurityScanDtos.ScanSummary;
import com.sentinelx.orchestration.dto.SecurityScanDtos.ScannerRawEvidenceResponse;
import com.sentinelx.orchestration.dto.SecurityScanDtos.SecurityScanResultResponse;
import com.sentinelx.orchestration.dto.SecurityScanDtos.UpdateVulnerabilityStatusRequest;
import com.sentinelx.orchestration.dto.SecurityScanDtos.VulnerabilitySummary;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Exposes Phase 5 White-box SAST, SCA, and Secret scanning endpoints, raw evidence, and vulnerability triage.
 */
@RestController
@RequestMapping("/api/v1")
public class SecurityScanController {

    private final SecurityScanService securityScanService;

    public SecurityScanController(SecurityScanService securityScanService) {
        this.securityScanService = securityScanService;
    }

    @PostMapping("/assessments/{assessmentKey}/execute-security")
    public ApiResponse<SecurityScanResultResponse> executeSecurityScan(
            @PathVariable String assessmentKey,
            @Valid @RequestBody(required = false) ExecuteSecurityScanRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(securityScanService.executeSecurityScan(
                assessmentKey, request, principal, servletRequest.getRemoteAddr()));
    }

    @PostMapping("/assessments/{assessmentKey}/execute-dast")
    public ApiResponse<SecurityScanResultResponse> executeDastScan(
            @PathVariable String assessmentKey,
            @Valid @RequestBody(required = false) ExecuteDastScanRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(securityScanService.executeDastScan(
                assessmentKey, request, principal, servletRequest.getRemoteAddr()));
    }

    @GetMapping("/assessments/{assessmentKey}/security-results")
    public ApiResponse<SecurityScanResultResponse> getSecurityResults(
            @PathVariable String assessmentKey,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(securityScanService.getAssessmentSecurityResults(assessmentKey, principal));
    }

    @GetMapping("/projects/{projectKey}/scans")
    public ApiResponse<List<ScanSummary>> listProjectScans(
            @PathVariable String projectKey,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(securityScanService.listProjectScans(projectKey, principal));
    }

    @GetMapping("/projects/{projectKey}/vulnerabilities")
    public ApiResponse<List<VulnerabilitySummary>> listProjectVulnerabilities(
            @PathVariable String projectKey,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(securityScanService.listProjectVulnerabilities(projectKey, principal));
    }

    @PatchMapping("/projects/{projectKey}/vulnerabilities/{vulnerabilityId}/status")
    public ApiResponse<VulnerabilitySummary> updateVulnerabilityStatus(
            @PathVariable String projectKey,
            @PathVariable Long vulnerabilityId,
            @Valid @RequestBody UpdateVulnerabilityStatusRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(securityScanService.updateVulnerabilityStatus(
                projectKey, vulnerabilityId, request, principal, servletRequest.getRemoteAddr()));
    }

    @GetMapping("/scans/{scanId}/raw-evidence")
    public ApiResponse<ScannerRawEvidenceResponse> getScanRawEvidence(
            @PathVariable Long scanId,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(securityScanService.getScanRawEvidence(scanId, principal));
    }
}
