package com.sentinelx.orchestration;

import com.sentinelx.authentication.AuditService;
import com.sentinelx.authentication.JwtTokenService;
import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.authentication.TenantAccessService;
import com.sentinelx.common.ConflictException;
import com.sentinelx.common.ResourceNotFoundException;
import com.sentinelx.orchestration.dto.ExecutionJobDtos.AgentJobResultRequest;
import com.sentinelx.orchestration.dto.ExecutionJobDtos.AgentLeasedJobPayload;
import com.sentinelx.orchestration.dto.ExecutionJobDtos.ExecutionJobSummary;
import com.sentinelx.orchestration.dto.RunnerDtos.AgentCreatedResponse;
import com.sentinelx.orchestration.dto.RunnerDtos.AgentHeartbeatRequest;
import com.sentinelx.orchestration.dto.RunnerDtos.AgentPollRequest;
import com.sentinelx.orchestration.dto.RunnerDtos.AgentSummary;
import com.sentinelx.orchestration.dto.RunnerDtos.RegisterAgentRequest;
import com.sentinelx.persistence.entity.OrganizationEntity;
import com.sentinelx.persistence.entity.RunnerAgentEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.repository.RunnerAgentRepository;
import com.sentinelx.persistence.repository.UserRepository;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Manages organization-scoped self-hosted runner agents, SHA-256 credentials, and heartbeats.
 */
@Service
public class RunnerAgentService {

    private static final String TOKEN_PREFIX_TAG = "sx_agent_";
    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();

    private final RunnerAgentRepository runnerAgentRepository;
    private final UserRepository userRepository;
    private final TenantAccessService tenantAccessService;
    private final JwtTokenService jwtTokenService;
    private final AuditService auditService;
    private final ExecutionManagerService executionManagerService;
    private final SecureRandom secureRandom = new SecureRandom();

    public RunnerAgentService(
            RunnerAgentRepository runnerAgentRepository,
            UserRepository userRepository,
            TenantAccessService tenantAccessService,
            JwtTokenService jwtTokenService,
            AuditService auditService) {
        this(runnerAgentRepository, userRepository, tenantAccessService,
                jwtTokenService, auditService, null);
    }

    @Autowired
    public RunnerAgentService(
            RunnerAgentRepository runnerAgentRepository,
            UserRepository userRepository,
            TenantAccessService tenantAccessService,
            JwtTokenService jwtTokenService,
            AuditService auditService,
            ExecutionManagerService executionManagerService) {
        this.runnerAgentRepository = runnerAgentRepository;
        this.userRepository = userRepository;
        this.tenantAccessService = tenantAccessService;
        this.jwtTokenService = jwtTokenService;
        this.auditService = auditService;
        this.executionManagerService = executionManagerService;
    }

    @Transactional(readOnly = true)
    public List<AgentSummary> listAgents(String orgSlug, SentinelUserPrincipal principal) {
        OrganizationEntity org = tenantAccessService.findOrganizationOrThrow(orgSlug);
        tenantAccessService.requireOrgRead(org, principal);
        return runnerAgentRepository.findByOrganizationIdOrderByCreatedAtDesc(org.getId()).stream()
                .map(RunnerAgentService::toSummary)
                .toList();
    }

    @Transactional
    public AgentCreatedResponse registerAgent(
            String orgSlug,
            RegisterAgentRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        OrganizationEntity org = tenantAccessService.findOrganizationOrThrow(orgSlug);
        tenantAccessService.requireOrgManage(org, principal);

        String requestedKey = request.agentKey();
        String agentKey = (requestedKey != null && !requestedKey.isBlank())
                ? requestedKey.trim().toLowerCase(Locale.ROOT)
                : "agent-" + UUID.randomUUID().toString().substring(0, 8);
        if (runnerAgentRepository.findByAgentKey(agentKey).isPresent()) {
            throw new ConflictException("Runner agent key already exists: " + agentKey);
        }

        UserEntity creator = userRepository.findById(principal.getUserId())
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        byte[] randomBytes = new byte[24];
        secureRandom.nextBytes(randomBytes);
        String plaintextToken = TOKEN_PREFIX_TAG + URL_ENCODER.encodeToString(randomBytes);
        String prefix = plaintextToken.substring(0, Math.min(plaintextToken.length(), 15));

        RunnerAgentEntity entity = new RunnerAgentEntity();
        entity.setOrganization(org);
        entity.setCreatedBy(creator);
        entity.setAgentKey(agentKey);
        entity.setDisplayName(request.displayName().trim());
        entity.setTokenPrefix(prefix);
        entity.setTokenHash(jwtTokenService.sha256Hex(plaintextToken));
        entity.setHostname(request.hostname() == null || request.hostname().isBlank()
                ? null
                : request.hostname().trim());
        entity.setCapabilities(normalizeCapabilities(request.capabilities()));
        entity.setAllowedScopes(normalizeScopes(request.allowedScopes()));
        entity.setMaxConcurrentJobs(request.maxConcurrentJobs() == null ? 2 : request.maxConcurrentJobs());
        if (request.tokenTtlDays() != null) {
            entity.setTokenExpiresAt(Instant.now().plusSeconds(request.tokenTtlDays() * 86_400L));
        }
        entity.setStatus("REGISTERED");

        RunnerAgentEntity saved = runnerAgentRepository.saveAndFlush(entity);
        auditService.record(
                creator,
                creator.getUsername(),
                "RUNNER_AGENT_REGISTER",
                "RUNNER_AGENT",
                saved.getAgentKey(),
                "SUCCESS",
                ipAddress,
                Map.of("orgSlug", org.getSlug(), "tokenPrefix", prefix));
        return new AgentCreatedResponse(toSummary(saved), plaintextToken);
    }

    @Transactional
    public AgentSummary revokeAgent(
            String orgSlug,
            String agentKey,
            SentinelUserPrincipal principal,
            String ipAddress) {
        OrganizationEntity org = tenantAccessService.findOrganizationOrThrow(orgSlug);
        tenantAccessService.requireOrgManage(org, principal);

        String normalizedKey = agentKey.trim().toLowerCase(Locale.ROOT);
        RunnerAgentEntity agent = runnerAgentRepository.findByAgentKey(normalizedKey)
                .orElseThrow(() -> new ResourceNotFoundException("Runner agent not found: " + normalizedKey));
        if (!agent.getOrganization().getId().equals(org.getId())) {
            throw new AccessDeniedException("Runner agent does not belong to organization " + org.getSlug());
        }
        if (!agent.isRevoked()) {
            agent.setRevokedAt(Instant.now());
            agent.setStatus("REVOKED");
            agent = runnerAgentRepository.saveAndFlush(agent);
        }
        UserEntity actor = userRepository.findById(principal.getUserId()).orElse(null);
        auditService.record(
                actor,
                principal.getUsername(),
                "RUNNER_AGENT_REVOKE",
                "RUNNER_AGENT",
                agent.getAgentKey(),
                "SUCCESS",
                ipAddress,
                Map.of("orgSlug", org.getSlug()));
        return toSummary(agent);
    }

    @Transactional
    public AgentCreatedResponse rotateToken(
            String orgSlug,
            String agentKey,
            SentinelUserPrincipal principal,
            String ipAddress) {
        OrganizationEntity org = tenantAccessService.findOrganizationOrThrow(orgSlug);
        tenantAccessService.requireOrgManage(org, principal);

        String normalizedKey = agentKey.trim().toLowerCase(Locale.ROOT);
        RunnerAgentEntity agent = runnerAgentRepository.findByAgentKey(normalizedKey)
                .orElseThrow(() -> new ResourceNotFoundException("Runner agent not found: " + normalizedKey));
        if (!agent.getOrganization().getId().equals(org.getId())) {
            throw new AccessDeniedException("Runner agent does not belong to organization " + org.getSlug());
        }
        if (agent.isRevoked()) {
            throw new ConflictException("Cannot rotate token for revoked agent " + agent.getAgentKey());
        }

        byte[] randomBytes = new byte[24];
        secureRandom.nextBytes(randomBytes);
        String plaintextToken = TOKEN_PREFIX_TAG + URL_ENCODER.encodeToString(randomBytes);
        String prefix = plaintextToken.substring(0, Math.min(plaintextToken.length(), 15));
        agent.setTokenPrefix(prefix);
        agent.setTokenHash(jwtTokenService.sha256Hex(plaintextToken));
        RunnerAgentEntity updated = runnerAgentRepository.saveAndFlush(agent);

        UserEntity actor = userRepository.findById(principal.getUserId()).orElse(null);
        auditService.record(
                actor,
                principal.getUsername(),
                "RUNNER_AGENT_TOKEN_ROTATED",
                "RUNNER_AGENT",
                updated.getAgentKey(),
                "SUCCESS",
                ipAddress,
                Map.of("orgSlug", org.getSlug(), "tokenPrefix", prefix));
        return new AgentCreatedResponse(toSummary(updated), plaintextToken);
    }

    @Transactional
    public AgentSummary heartbeat(
            String agentKey,
            String providedToken,
            AgentHeartbeatRequest request,
            String ipAddress) {
        RunnerAgentEntity agent = authenticateAgent(agentKey, providedToken);

        if (request != null) {
            if (request.hostname() != null && !request.hostname().isBlank()) {
                agent.setHostname(request.hostname().trim());
            }
            if (request.capabilities() != null && !request.capabilities().isEmpty()) {
                agent.setCapabilities(normalizeCapabilities(request.capabilities()));
            }
            String reqStatus = request.status();
            if (reqStatus != null && Set.of("ONLINE", "BUSY", "IDLE").contains(reqStatus.trim().toUpperCase(Locale.ROOT))) {
                agent.setStatus(reqStatus.trim().toUpperCase(Locale.ROOT));
            } else {
                agent.setStatus("ONLINE");
            }
        } else {
            agent.setStatus("ONLINE");
        }
        agent.setLastHeartbeatAt(Instant.now());
        RunnerAgentEntity updated = runnerAgentRepository.saveAndFlush(agent);

        auditService.record(
                null,
                "agent:" + updated.getAgentKey(),
                "RUNNER_AGENT_HEARTBEAT",
                "RUNNER_AGENT",
                updated.getAgentKey(),
                "SUCCESS",
                ipAddress,
                Map.of("status", updated.getStatus()));
        return toSummary(updated);
    }

    @Transactional
    public AgentLeasedJobPayload pollNextJob(
            String agentKey,
            String providedToken,
            AgentPollRequest request,
            String ipAddress) {
        RunnerAgentEntity agent = authenticateAgent(agentKey, providedToken);
        if (request != null) {
            if (request.hostname() != null && !request.hostname().isBlank()) {
                agent.setHostname(request.hostname().trim());
            }
            if (request.capabilities() != null && !request.capabilities().isEmpty()) {
                agent.setCapabilities(normalizeCapabilities(request.capabilities()));
            }
        }
        agent.setLastHeartbeatAt(Instant.now());
        RunnerAgentEntity saved = runnerAgentRepository.saveAndFlush(agent);
        if (executionManagerService == null) {
            return null;
        }
        return executionManagerService.pollNextJobForAgent(saved);
    }

    @Transactional
    public ExecutionJobSummary submitJobResult(
            String agentKey,
            String jobKey,
            String providedToken,
            AgentJobResultRequest request,
            String ipAddress) {
        RunnerAgentEntity agent = authenticateAgent(agentKey, providedToken);
        if (executionManagerService == null) {
            throw new IllegalStateException("ExecutionManagerService not configured");
        }
        return executionManagerService.submitAgentJobResult(agent, jobKey, request, ipAddress);
    }

    private RunnerAgentEntity authenticateAgent(String agentKey, String providedToken) {
        if (providedToken == null || providedToken.isBlank()) {
            throw new BadCredentialsException("Missing X-SentinelX-Agent-Token header");
        }
        String normalizedKey = agentKey.trim().toLowerCase(Locale.ROOT);
        RunnerAgentEntity agent = runnerAgentRepository.findByAgentKey(normalizedKey)
                .orElseThrow(() -> new BadCredentialsException("Invalid runner agent credentials"));

        String presentedHash = jwtTokenService.sha256Hex(providedToken.trim());
        boolean hashMatches = MessageDigest.isEqual(
                presentedHash.getBytes(StandardCharsets.UTF_8),
                agent.getTokenHash().getBytes(StandardCharsets.UTF_8));
        if (!hashMatches) {
            throw new BadCredentialsException("Invalid runner agent credentials");
        }
        if (agent.isRevoked()) {
            throw new AccessDeniedException("Runner agent token has been revoked");
        }
        if (agent.isTokenExpired()) {
            throw new AccessDeniedException("Runner agent credential has expired; rotate token");
        }
        return agent;
    }

    private static String normalizeCapabilities(List<String> rawCaps) {
        if (rawCaps == null || rawCaps.isEmpty()) {
            return "DOCKER,PLAYWRIGHT,LOCALHOST";
        }
        List<String> clean = rawCaps.stream()
                .filter(c -> c != null && !c.isBlank())
                .map(c -> c.trim().toUpperCase(Locale.ROOT))
                .distinct()
                .toList();
        return clean.isEmpty() ? "DOCKER,PLAYWRIGHT,LOCALHOST" : String.join(",", clean);
    }

    private static String normalizeScopes(List<String> rawScopes) {
        if (rawScopes == null || rawScopes.isEmpty()) {
            return "QA_RUN,API_CONTRACT,API_MUTATION";
        }
        List<String> clean = rawScopes.stream()
                .filter(s -> s != null && !s.isBlank())
                .map(s -> s.trim().toUpperCase(Locale.ROOT))
                .distinct()
                .toList();
        return clean.isEmpty() ? "QA_RUN,API_CONTRACT,API_MUTATION" : String.join(",", clean);
    }

    public static AgentSummary toSummary(RunnerAgentEntity entity) {
        List<String> caps = Arrays.stream(entity.getCapabilities().split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();
        List<String> scopes = Arrays.stream((entity.getAllowedScopes() == null
                ? "QA_RUN"
                : entity.getAllowedScopes()).split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();
        return new AgentSummary(
                entity.getId(),
                entity.getAgentKey(),
                entity.getDisplayName(),
                entity.getTokenPrefix(),
                entity.getHostname(),
                caps,
                entity.getStatus(),
                entity.getLastHeartbeatAt(),
                entity.getRevokedAt(),
                entity.getCreatedAt(),
                scopes,
                entity.getMaxConcurrentJobs(),
                entity.getCurrentActiveJobs(),
                entity.getTokenExpiresAt());
    }
}
