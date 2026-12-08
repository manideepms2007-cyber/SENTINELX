package com.sentinelx.orchestration;

import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.common.ApiResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiChatRequest;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiChatResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiFixCodeRequest;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiFixCodeResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiGenerateTestsRequest;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiGenerateTestsResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiOptimizeCodeRequest;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiOptimizeCodeResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiProvidersCatalogResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiRootCauseRequest;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiRootCauseResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiThreatResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.GeneratedTestSpecSummary;
import com.sentinelx.orchestration.dto.AiAssistantDtos.ReviewGeneratedTestRequest;
import com.sentinelx.orchestration.dto.AiAssistantDtos.ThreatAnalyzeRequest;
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
 * Exposes tenant-isolated AI Threat Analysis, Copilot Chat, Code Fix, Optimizer, RCA, and Test Generation endpoints.
 */
@RestController
@RequestMapping("/api/v1/projects/{projectKey}/ai")
public class AiAssistantController {

    private final AiAssistantService aiAssistantService;

    public AiAssistantController(AiAssistantService aiAssistantService) {
        this.aiAssistantService = aiAssistantService;
    }

    @PostMapping("/threats")
    public ApiResponse<AiThreatResponse> analyzeThreats(
            @PathVariable String projectKey,
            @Valid @RequestBody(required = false) ThreatAnalyzeRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(aiAssistantService.analyzeProjectThreats(
                projectKey, request, principal, servletRequest.getRemoteAddr()));
    }

    @PostMapping("/fix-code")
    public ApiResponse<AiFixCodeResponse> fixCode(
            @PathVariable String projectKey,
            @Valid @RequestBody(required = false) AiFixCodeRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(aiAssistantService.fixCode(
                projectKey, request, principal, servletRequest.getRemoteAddr()));
    }

    @PostMapping("/optimize-code")
    public ApiResponse<AiOptimizeCodeResponse> optimizeCode(
            @PathVariable String projectKey,
            @Valid @RequestBody AiOptimizeCodeRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(aiAssistantService.optimizeCode(
                projectKey, request, principal, servletRequest.getRemoteAddr()));
    }

    @PostMapping("/chat")
    public ApiResponse<AiChatResponse> chat(
            @PathVariable String projectKey,
            @Valid @RequestBody AiChatRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(aiAssistantService.chat(
                projectKey, request, principal, servletRequest.getRemoteAddr()));
    }

    @GetMapping("/providers")
    public ApiResponse<AiProvidersCatalogResponse> listProviders(
            @PathVariable String projectKey,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(aiAssistantService.listAiProviders(projectKey, principal));
    }

    @PostMapping("/root-cause")
    public ApiResponse<AiRootCauseResponse> analyzeRootCause(
            @PathVariable String projectKey,
            @Valid @RequestBody(required = false) AiRootCauseRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(aiAssistantService.analyzeRootCause(
                projectKey, request, principal, servletRequest.getRemoteAddr()));
    }

    @GetMapping("/root-cause/history")
    public ApiResponse<List<AiRootCauseResponse>> listRootCauseHistory(
            @PathVariable String projectKey,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(aiAssistantService.listRootCauseHistory(projectKey, principal));
    }

    @PostMapping("/generate-tests")
    public ApiResponse<AiGenerateTestsResponse> generateTests(
            @PathVariable String projectKey,
            @Valid @RequestBody(required = false) AiGenerateTestsRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(aiAssistantService.generateTests(
                projectKey, request, principal, servletRequest.getRemoteAddr()));
    }

    @GetMapping("/generated-tests")
    public ApiResponse<List<GeneratedTestSpecSummary>> listGeneratedTests(
            @PathVariable String projectKey,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(aiAssistantService.listGeneratedTests(projectKey, principal));
    }

    @PatchMapping("/generated-tests/{specId}/review")
    public ApiResponse<GeneratedTestSpecSummary> reviewGeneratedTest(
            @PathVariable String projectKey,
            @PathVariable Long specId,
            @Valid @RequestBody ReviewGeneratedTestRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(aiAssistantService.reviewGeneratedTest(
                projectKey, specId, request, principal, servletRequest.getRemoteAddr()));
    }
}
