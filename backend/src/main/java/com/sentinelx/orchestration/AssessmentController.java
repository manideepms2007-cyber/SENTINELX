package com.sentinelx.orchestration;

import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.common.ApiResponse;
import com.sentinelx.orchestration.dto.AssessmentDtos;
import com.sentinelx.orchestration.dto.AssessmentDtos.AssessmentSummary;
import com.sentinelx.orchestration.dto.AssessmentDtos.CreateAssessmentRequest;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Exposes unified application assessment orchestration and retest endpoints.
 */
@RestController
@RequestMapping("/api/v1")
public class AssessmentController {

    private final AssessmentService assessmentService;

    public AssessmentController(AssessmentService assessmentService) {
        this.assessmentService = assessmentService;
    }

    @GetMapping("/system/testing-categories")
    public ApiResponse<List<String>> listTestingCategories() {
        return ApiResponse.ok(AssessmentDtos.CANONICAL_CATEGORIES);
    }

    @GetMapping("/projects/{projectKey}/assessments")
    public ApiResponse<List<AssessmentSummary>> listProjectAssessments(
            @PathVariable String projectKey,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(assessmentService.listProjectAssessments(projectKey, principal));
    }

    @PostMapping("/projects/{projectKey}/assessments")
    public ResponseEntity<ApiResponse<AssessmentSummary>> createAssessment(
            @PathVariable String projectKey,
            @Valid @RequestBody CreateAssessmentRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        AssessmentSummary created = assessmentService.createAssessment(
                projectKey, request, principal, servletRequest.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok(created));
    }

    @GetMapping("/assessments/{assessmentKey}")
    public ApiResponse<AssessmentSummary> getAssessment(
            @PathVariable String assessmentKey,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(assessmentService.getAssessment(assessmentKey, principal));
    }

    @PostMapping("/assessments/{assessmentKey}/retest")
    public ResponseEntity<ApiResponse<AssessmentSummary>> retestAssessment(
            @PathVariable String assessmentKey,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        AssessmentSummary created = assessmentService.retestAssessment(
                assessmentKey, principal, servletRequest.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok(created));
    }
}

