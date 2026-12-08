package com.sentinelx.orchestration;

import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.common.ApiResponse;
import com.sentinelx.orchestration.EvidenceCollectorService.LoadedArtifact;
import com.sentinelx.orchestration.dto.ExecutionJobDtos.QaEvidenceArtifactSummary;
import com.sentinelx.orchestration.dto.QaDtos.BugReportSummary;
import com.sentinelx.orchestration.dto.QaDtos.ExecuteQaRequest;
import com.sentinelx.orchestration.dto.QaDtos.QaAssessmentResultResponse;
import com.sentinelx.orchestration.dto.QaDtos.UpdateBugStatusRequest;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Exposes automated QA execution, result inspection, evidence artifacts, and defect triage endpoints.
 */
@RestController
@RequestMapping("/api/v1")
public class QaAutomationController {

    private final QaAutomationService qaAutomationService;
    private final EvidenceCollectorService evidenceCollectorService;

    public QaAutomationController(QaAutomationService qaAutomationService) {
        this(qaAutomationService, null);
    }

    @Autowired
    public QaAutomationController(
            QaAutomationService qaAutomationService,
            EvidenceCollectorService evidenceCollectorService) {
        this.qaAutomationService = qaAutomationService;
        this.evidenceCollectorService = evidenceCollectorService;
    }

    @PostMapping("/assessments/{assessmentKey}/execute-qa")
    public ApiResponse<QaAssessmentResultResponse> executeQa(
            @PathVariable String assessmentKey,
            @Valid @RequestBody(required = false) ExecuteQaRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(qaAutomationService.executeQaAssessment(
                assessmentKey, request, principal, servletRequest.getRemoteAddr()));
    }

    @GetMapping("/assessments/{assessmentKey}/qa-results")
    public ApiResponse<QaAssessmentResultResponse> getQaResults(
            @PathVariable String assessmentKey,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(qaAutomationService.getQaResults(assessmentKey, principal));
    }

    @GetMapping(value = "/assessments/{assessmentKey}/screenshots/{fileName}", produces = MediaType.IMAGE_PNG_VALUE)
    public ResponseEntity<byte[]> getScreenshot(
            @PathVariable String assessmentKey,
            @PathVariable String fileName,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        byte[] bytes = qaAutomationService.loadScreenshotBytes(assessmentKey, fileName, principal);
        return ResponseEntity.ok()
                .contentType(MediaType.IMAGE_PNG)
                .body(bytes);
    }

    @GetMapping(value = "/assessments/{assessmentKey}/traces/{fileName}", produces = "application/zip")
    public ResponseEntity<byte[]> getTrace(
            @PathVariable String assessmentKey,
            @PathVariable String fileName,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        byte[] bytes = qaAutomationService.loadTraceBytes(assessmentKey, fileName, principal);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + fileName + "\"")
                .contentType(MediaType.parseMediaType("application/zip"))
                .body(bytes);
    }

    @GetMapping("/assessments/{assessmentKey}/artifacts")
    public ApiResponse<List<QaEvidenceArtifactSummary>> listArtifacts(
            @PathVariable String assessmentKey,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        List<QaEvidenceArtifactSummary> list = evidenceCollectorService == null
                ? List.of()
                : evidenceCollectorService.listArtifacts(assessmentKey, principal);
        return ApiResponse.ok(list);
    }

    @GetMapping("/assessments/{assessmentKey}/artifacts/{artifactId}/download")
    public ResponseEntity<byte[]> downloadArtifact(
            @PathVariable String assessmentKey,
            @PathVariable Long artifactId,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        if (evidenceCollectorService == null) {
            return ResponseEntity.notFound().build();
        }
        LoadedArtifact loaded = evidenceCollectorService.loadArtifactBytes(
                assessmentKey, artifactId, principal);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=\"" + loaded.fileName() + "\"")
                .contentType(MediaType.parseMediaType(loaded.contentType()))
                .body(loaded.bytes());
    }

    @GetMapping("/projects/{projectKey}/bugs")
    public ApiResponse<List<BugReportSummary>> listProjectBugs(
            @PathVariable String projectKey,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(qaAutomationService.listProjectBugs(projectKey, principal));
    }

    @PatchMapping("/projects/{projectKey}/bugs/{bugId}/status")
    public ApiResponse<BugReportSummary> updateBugStatus(
            @PathVariable String projectKey,
            @PathVariable Long bugId,
            @Valid @RequestBody UpdateBugStatusRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(qaAutomationService.updateBugStatus(
                projectKey, bugId, request, principal, servletRequest.getRemoteAddr()));
    }
}
