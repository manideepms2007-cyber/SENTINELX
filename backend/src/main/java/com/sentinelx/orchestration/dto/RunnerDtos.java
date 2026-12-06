package com.sentinelx.orchestration.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;

/**
 * Request and response contracts for Phase 7 self-hosted runner agents.
 */
public final class RunnerDtos {

    private RunnerDtos() {
    }

    public record RegisterAgentRequest(
            @NotBlank @Size(min = 2, max = 120) String displayName,
            @Size(max = 64)
            @Pattern(regexp = "^[A-Za-z0-9_.-]*$", message = "agentKey must be alphanumeric, hyphen, underscore, or dot")
            String agentKey,
            @Size(max = 255) String hostname,
            List<String> capabilities) {
    }

    public record AgentHeartbeatRequest(
            @Size(max = 255) String hostname,
            List<String> capabilities,
            @Size(max = 24) String status) {
    }

    public record AgentSummary(
            Long id,
            String agentKey,
            String displayName,
            String tokenPrefix,
            String hostname,
            List<String> capabilities,
            String status,
            Instant lastHeartbeatAt,
            Instant revokedAt,
            Instant createdAt) {
    }

    public record AgentCreatedResponse(
            AgentSummary agent,
            String plaintextToken) {
    }
}
