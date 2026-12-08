package com.sentinelx.orchestration.dto;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;

/**
 * Request and response contracts for self-hosted runner agents.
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
            List<String> capabilities,
            List<String> allowedScopes,
            @Min(1) @Max(16) Integer maxConcurrentJobs,
            @Min(1) @Max(365) Integer tokenTtlDays) {

        public RegisterAgentRequest(
                String displayName,
                String agentKey,
                String hostname,
                List<String> capabilities) {
            this(displayName, agentKey, hostname, capabilities, null, null, null);
        }
    }

    public record AgentHeartbeatRequest(
            @Size(max = 255) String hostname,
            List<String> capabilities,
            @Size(max = 24) String status) {
    }

    public record AgentPollRequest(
            @Size(max = 255) String hostname,
            List<String> capabilities) {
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
            Instant createdAt,
            List<String> allowedScopes,
            int maxConcurrentJobs,
            int currentActiveJobs,
            Instant tokenExpiresAt) {

        public AgentSummary(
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
            this(id, agentKey, displayName, tokenPrefix, hostname, capabilities, status,
                    lastHeartbeatAt, revokedAt, createdAt, List.of("QA_RUN", "API_CONTRACT", "API_MUTATION"),
                    2, 0, null);
        }
    }

    public record AgentCreatedResponse(
            AgentSummary agent,
            String plaintextToken) {
    }
}
