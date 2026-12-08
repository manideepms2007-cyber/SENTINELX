package com.sentinelx.orchestration;

import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.common.ApiResponse;
import com.sentinelx.orchestration.dto.ExecutionJobDtos.ExecutionJobSummary;
import com.sentinelx.orchestration.dto.ExecutionJobDtos.SubmitExecutionJobRequest;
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
 * Exposes job queue submission, status tracking, and cancellation for isolated QA/security execution.
 */
@RestController
@RequestMapping("/api/v1")
public class ExecutionJobController {

    private final ExecutionManagerService executionManagerService;

    public ExecutionJobController(ExecutionManagerService executionManagerService) {
        this.executionManagerService = executionManagerService;
    }

    @PostMapping("/assessments/{assessmentKey}/jobs")
    public ResponseEntity<ApiResponse<ExecutionJobSummary>> submitJob(
            @PathVariable String assessmentKey,
            @Valid @RequestBody(required = false) SubmitExecutionJobRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        ExecutionJobSummary job = executionManagerService.submitJob(
                assessmentKey, request, principal, servletRequest.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(ApiResponse.ok(job));
    }

    @GetMapping("/projects/{projectKey}/jobs")
    public ApiResponse<List<ExecutionJobSummary>> listProjectJobs(
            @PathVariable String projectKey,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(executionManagerService.listProjectJobs(projectKey, principal));
    }

    @GetMapping("/jobs/{jobKey}")
    public ApiResponse<ExecutionJobSummary> getJob(
            @PathVariable String jobKey,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(executionManagerService.getJob(jobKey, principal));
    }

    @PostMapping("/jobs/{jobKey}/cancel")
    public ApiResponse<ExecutionJobSummary> cancelJob(
            @PathVariable String jobKey,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(executionManagerService.cancelJob(
                jobKey, principal, servletRequest.getRemoteAddr()));
    }
}
