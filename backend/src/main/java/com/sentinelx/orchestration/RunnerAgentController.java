package com.sentinelx.orchestration;

import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.common.ApiResponse;
import com.sentinelx.orchestration.dto.ExecutionJobDtos.AgentJobResultRequest;
import com.sentinelx.orchestration.dto.ExecutionJobDtos.AgentLeasedJobPayload;
import com.sentinelx.orchestration.dto.ExecutionJobDtos.ExecutionJobSummary;
import com.sentinelx.orchestration.dto.RunnerDtos.AgentCreatedResponse;
import com.sentinelx.orchestration.dto.RunnerDtos.AgentHeartbeatRequest;
import com.sentinelx.orchestration.dto.RunnerDtos.AgentPollRequest;
import com.sentinelx.orchestration.dto.RunnerDtos.AgentSummary;
import com.sentinelx.orchestration.dto.RunnerDtos.RegisterAgentRequest;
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
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Exposes self-hosted runner agent registration, revocation, listing, and token-authenticated heartbeats.
 */
@RestController
@RequestMapping("/api/v1")
public class RunnerAgentController {

    private final RunnerAgentService runnerAgentService;

    public RunnerAgentController(RunnerAgentService runnerAgentService) {
        this.runnerAgentService = runnerAgentService;
    }

    @GetMapping("/orgs/{slug}/agents")
    public ApiResponse<List<AgentSummary>> listAgents(
            @PathVariable String slug,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(runnerAgentService.listAgents(slug, principal));
    }

    @PostMapping("/orgs/{slug}/agents/register")
    public ResponseEntity<ApiResponse<AgentCreatedResponse>> registerAgent(
            @PathVariable String slug,
            @Valid @RequestBody RegisterAgentRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        AgentCreatedResponse created = runnerAgentService.registerAgent(
                slug, request, principal, servletRequest.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok(created));
    }

    @PostMapping("/orgs/{slug}/agents/{agentKey}/revoke")
    public ApiResponse<AgentSummary> revokeAgent(
            @PathVariable String slug,
            @PathVariable String agentKey,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(runnerAgentService.revokeAgent(
                slug, agentKey, principal, servletRequest.getRemoteAddr()));
    }

    @PostMapping("/orgs/{slug}/agents/{agentKey}/rotate-token")
    public ApiResponse<AgentCreatedResponse> rotateToken(
            @PathVariable String slug,
            @PathVariable String agentKey,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(runnerAgentService.rotateToken(
                slug, agentKey, principal, servletRequest.getRemoteAddr()));
    }

    @PostMapping("/agents/{agentKey}/heartbeat")
    public ApiResponse<AgentSummary> heartbeat(
            @PathVariable String agentKey,
            @RequestHeader(value = "X-SentinelX-Agent-Token", required = false) String agentToken,
            @Valid @RequestBody(required = false) AgentHeartbeatRequest request,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(runnerAgentService.heartbeat(
                agentKey, agentToken, request, servletRequest.getRemoteAddr()));
    }

    @PostMapping("/agents/{agentKey}/jobs/poll")
    public ResponseEntity<ApiResponse<AgentLeasedJobPayload>> pollNextJob(
            @PathVariable String agentKey,
            @RequestHeader(value = "X-SentinelX-Agent-Token", required = false) String agentToken,
            @Valid @RequestBody(required = false) AgentPollRequest request,
            HttpServletRequest servletRequest) {
        AgentLeasedJobPayload leased = runnerAgentService.pollNextJob(
                agentKey, agentToken, request, servletRequest.getRemoteAddr());
        if (leased == null) {
            return ResponseEntity.noContent().build();
        }
        return ResponseEntity.ok(ApiResponse.ok(leased));
    }

    @PostMapping("/agents/{agentKey}/jobs/{jobKey}/result")
    public ApiResponse<ExecutionJobSummary> submitJobResult(
            @PathVariable String agentKey,
            @PathVariable String jobKey,
            @RequestHeader(value = "X-SentinelX-Agent-Token", required = false) String agentToken,
            @Valid @RequestBody AgentJobResultRequest request,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(runnerAgentService.submitJobResult(
                agentKey, jobKey, agentToken, request, servletRequest.getRemoteAddr()));
    }
}
