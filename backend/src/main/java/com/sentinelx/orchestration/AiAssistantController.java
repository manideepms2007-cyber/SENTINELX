package com.sentinelx.orchestration;

import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.common.ApiResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiChatRequest;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiChatResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiFixCodeRequest;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiFixCodeResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiOptimizeCodeRequest;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiOptimizeCodeResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiThreatResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.ThreatAnalyzeRequest;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Exposes tenant-isolated AI Threat Analysis, Copilot Chat, Exact Error Code Fix, and Code Optimizer endpoints.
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
}
