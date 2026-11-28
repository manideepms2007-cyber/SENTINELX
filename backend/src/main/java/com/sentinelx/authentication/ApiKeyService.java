package com.sentinelx.authentication;

import com.sentinelx.authentication.dto.AuthDtos.ApiKeyCreatedResponse;
import com.sentinelx.authentication.dto.AuthDtos.ApiKeySummary;
import com.sentinelx.authentication.dto.AuthDtos.CreateApiKeyRequest;
import com.sentinelx.common.ResourceNotFoundException;
import com.sentinelx.persistence.entity.ApiKeyEntity;
import com.sentinelx.persistence.entity.OrganizationEntity;
import com.sentinelx.persistence.entity.ProjectEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.repository.ApiKeyRepository;
import com.sentinelx.persistence.repository.ProjectRepository;
import com.sentinelx.persistence.repository.UserRepository;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Generates, lists, and revokes organization- and project-scoped API keys for CI/CD integration.
 */
@Service
public class ApiKeyService {

    private static final String KEY_PREFIX_TAG = "sx_live_";
    private static final Set<String> ALLOWED_SCOPES = Set.of("READ", "SCOPE_WRITE", "ASSESS_RUN");
    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();

    private final ApiKeyRepository apiKeyRepository;
    private final ProjectRepository projectRepository;
    private final UserRepository userRepository;
    private final TenantAccessService tenantAccessService;
    private final JwtTokenService jwtTokenService;
    private final AuditService auditService;
    private final SecureRandom secureRandom = new SecureRandom();

    public ApiKeyService(
            ApiKeyRepository apiKeyRepository,
            ProjectRepository projectRepository,
            UserRepository userRepository,
            TenantAccessService tenantAccessService,
            JwtTokenService jwtTokenService,
            AuditService auditService) {
        this.apiKeyRepository = apiKeyRepository;
        this.projectRepository = projectRepository;
        this.userRepository = userRepository;
        this.tenantAccessService = tenantAccessService;
        this.jwtTokenService = jwtTokenService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public List<ApiKeySummary> listKeys(String orgSlug, SentinelUserPrincipal principal) {
        OrganizationEntity org = tenantAccessService.findOrganizationOrThrow(orgSlug);
        tenantAccessService.requireOrgManage(org, principal);
        return apiKeyRepository.findByOrganizationIdOrderByCreatedAtDesc(org.getId()).stream()
                .map(ApiKeyService::toSummary)
                .toList();
    }

    @Transactional
    public ApiKeyCreatedResponse createKey(
            String orgSlug,
            CreateApiKeyRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        OrganizationEntity org = tenantAccessService.findOrganizationOrThrow(orgSlug);
        tenantAccessService.requireOrgManage(org, principal);

        ProjectEntity scopedProject = null;
        if (request.projectKey() != null && !request.projectKey().isBlank()) {
            String normalizedKey = request.projectKey().trim().toUpperCase(Locale.ROOT);
            scopedProject = projectRepository.findByProjectKey(normalizedKey)
                    .orElseThrow(() -> new ResourceNotFoundException("Project not found: " + normalizedKey));
            if (scopedProject.getOrganization() == null
                    || !scopedProject.getOrganization().getId().equals(org.getId())) {
                throw new IllegalArgumentException(
                        "Project " + normalizedKey + " does not belong to organization " + org.getSlug());
            }
        }

        List<String> normalizedScopes = normalizeScopes(request.scopes());
        Instant expiresAt = null;
        if (request.expiresInDays() != null) {
            if (request.expiresInDays() < 1 || request.expiresInDays() > 365) {
                throw new IllegalArgumentException("expiresInDays must be between 1 and 365");
            }
            expiresAt = Instant.now().plus(request.expiresInDays(), ChronoUnit.DAYS);
        }

        UserEntity creator = userRepository.findById(principal.getUserId())
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        byte[] randomBytes = new byte[24];
        secureRandom.nextBytes(randomBytes);
        String plaintext = KEY_PREFIX_TAG + URL_ENCODER.encodeToString(randomBytes);
        String prefix = plaintext.substring(0, Math.min(plaintext.length(), 14));

        ApiKeyEntity entity = new ApiKeyEntity();
        entity.setOrganization(org);
        entity.setProject(scopedProject);
        entity.setCreatedBy(creator);
        entity.setName(request.name().trim());
        entity.setKeyPrefix(prefix);
        entity.setKeyHash(jwtTokenService.sha256Hex(plaintext));
        entity.setScopes(String.join(",", normalizedScopes));
        entity.setExpiresAt(expiresAt);
        ApiKeyEntity saved = apiKeyRepository.saveAndFlush(entity);

        auditService.record(
                creator,
                creator.getUsername(),
                "API_KEY_CREATE",
                "API_KEY",
                String.valueOf(saved.getId()),
                "SUCCESS",
                ipAddress,
                Map.of("orgSlug", org.getSlug(), "keyPrefix", prefix, "scopes", normalizedScopes));
        return new ApiKeyCreatedResponse(toSummary(saved), plaintext);
    }

    @Transactional
    public ApiKeySummary revokeKey(
            String orgSlug,
            Long keyId,
            SentinelUserPrincipal principal,
            String ipAddress) {
        OrganizationEntity org = tenantAccessService.findOrganizationOrThrow(orgSlug);
        tenantAccessService.requireOrgManage(org, principal);

        ApiKeyEntity key = apiKeyRepository.findByIdAndOrganizationId(keyId, org.getId())
                .orElseThrow(() -> new ResourceNotFoundException("API key not found: " + keyId));
        if (!key.isRevoked()) {
            key.setRevokedAt(Instant.now());
            key = apiKeyRepository.saveAndFlush(key);
        }

        UserEntity actor = userRepository.findById(principal.getUserId()).orElse(null);
        auditService.record(
                actor,
                principal.getUsername(),
                "API_KEY_REVOKE",
                "API_KEY",
                String.valueOf(key.getId()),
                "SUCCESS",
                ipAddress,
                Map.of("orgSlug", org.getSlug(), "keyPrefix", key.getKeyPrefix()));
        return toSummary(key);
    }

    private static List<String> normalizeScopes(List<String> rawScopes) {
        if (rawScopes == null || rawScopes.isEmpty()) {
            return List.of("READ", "ASSESS_RUN");
        }
        List<String> clean = rawScopes.stream()
                .map(s -> s.trim().toUpperCase(Locale.ROOT))
                .filter(s -> !s.isEmpty())
                .distinct()
                .toList();
        if (clean.isEmpty()) {
            return List.of("READ", "ASSESS_RUN");
        }
        for (String scope : clean) {
            if (!ALLOWED_SCOPES.contains(scope)) {
                throw new IllegalArgumentException("Unsupported API key scope: " + scope);
            }
        }
        return clean;
    }

    private static ApiKeySummary toSummary(ApiKeyEntity key) {
        List<String> scopes = Arrays.stream(key.getScopes().split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();
        return new ApiKeySummary(
                key.getId(),
                key.getOrganization().getSlug(),
                key.getProject() != null ? key.getProject().getProjectKey() : null,
                key.getName(),
                key.getKeyPrefix(),
                scopes,
                key.getLastUsedAt(),
                key.getExpiresAt(),
                key.getRevokedAt(),
                key.getCreatedBy() != null ? key.getCreatedBy().getUsername() : null,
                key.getCreatedAt());
    }
}

