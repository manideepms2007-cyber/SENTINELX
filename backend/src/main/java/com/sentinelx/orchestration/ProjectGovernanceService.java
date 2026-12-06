package com.sentinelx.orchestration;

import com.sentinelx.authentication.AuditService;
import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.authentication.TenantAccessService;
import com.sentinelx.common.ConflictException;
import com.sentinelx.common.ResourceNotFoundException;
import com.sentinelx.common.ScopeViolationException;
import com.sentinelx.orchestration.dto.ScopeDtos.AllowlistResponse;
import com.sentinelx.orchestration.dto.ScopeDtos.AssetSummary;
import com.sentinelx.orchestration.dto.ScopeDtos.CreateProjectRequest;
import com.sentinelx.orchestration.dto.ScopeDtos.ProjectSummary;
import com.sentinelx.orchestration.dto.ScopeDtos.RegisterAssetRequest;
import com.sentinelx.orchestration.dto.ScopeDtos.ScopeValidationResponse;
import com.sentinelx.orchestration.dto.ScopeDtos.TargetDiscoverySummary;
import com.sentinelx.orchestration.dto.ScopeDtos.VerificationChallengeRequest;
import com.sentinelx.orchestration.dto.ScopeDtos.VerificationChallengeResponse;
import com.sentinelx.orchestration.dto.ScopeDtos.VerifyAssetOwnershipRequest;
import com.sentinelx.persistence.entity.AssetEntity;
import com.sentinelx.persistence.entity.OrganizationEntity;
import com.sentinelx.persistence.entity.ProjectEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.graph.AssetGraphService;
import com.sentinelx.persistence.redis.RedisStateService;
import com.sentinelx.persistence.repository.AssetRepository;
import com.sentinelx.persistence.repository.ProjectRepository;
import com.sentinelx.persistence.repository.UserRepository;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Manages tenant-isolated projects, application onboarding, ownership verification,
 * administrative target approvals, and Redis allowlist caching.
 */
@Service
public class ProjectGovernanceService {

    private static final Logger log = LoggerFactory.getLogger(ProjectGovernanceService.class);

    private final ProjectRepository projectRepository;
    private final AssetRepository assetRepository;
    private final UserRepository userRepository;
    private final RedisStateService redisStateService;
    private final AssetGraphService assetGraphService;
    private final AuditService auditService;
    private final TargetScopeService targetScopeService;
    private final TenantAccessService tenantAccessService;
    private final OwnershipProofVerifier ownershipProofVerifier;
    private final SecurityEngineClient securityEngineClient;
    private final SecureRandom secureRandom = new SecureRandom();

    public ProjectGovernanceService(
            ProjectRepository projectRepository,
            AssetRepository assetRepository,
            UserRepository userRepository,
            RedisStateService redisStateService,
            AssetGraphService assetGraphService,
            AuditService auditService,
            TargetScopeService targetScopeService,
            TenantAccessService tenantAccessService) {
        this(projectRepository, assetRepository, userRepository, redisStateService,
                assetGraphService, auditService, targetScopeService, tenantAccessService,
                new OwnershipProofVerifier(), null);
    }

    public ProjectGovernanceService(
            ProjectRepository projectRepository,
            AssetRepository assetRepository,
            UserRepository userRepository,
            RedisStateService redisStateService,
            AssetGraphService assetGraphService,
            AuditService auditService,
            TargetScopeService targetScopeService,
            TenantAccessService tenantAccessService,
            OwnershipProofVerifier ownershipProofVerifier) {
        this(projectRepository, assetRepository, userRepository, redisStateService,
                assetGraphService, auditService, targetScopeService, tenantAccessService,
                ownershipProofVerifier, null);
    }

    @Autowired
    public ProjectGovernanceService(
            ProjectRepository projectRepository,
            AssetRepository assetRepository,
            UserRepository userRepository,
            RedisStateService redisStateService,
            AssetGraphService assetGraphService,
            AuditService auditService,
            TargetScopeService targetScopeService,
            TenantAccessService tenantAccessService,
            OwnershipProofVerifier ownershipProofVerifier,
            SecurityEngineClient securityEngineClient) {
        this.projectRepository = projectRepository;
        this.assetRepository = assetRepository;
        this.userRepository = userRepository;
        this.redisStateService = redisStateService;
        this.assetGraphService = assetGraphService;
        this.auditService = auditService;
        this.targetScopeService = targetScopeService;
        this.tenantAccessService = tenantAccessService;
        this.ownershipProofVerifier = ownershipProofVerifier != null
                ? ownershipProofVerifier
                : new OwnershipProofVerifier();
        this.securityEngineClient = securityEngineClient;
    }

    @Transactional(readOnly = true)
    public List<ProjectSummary> listProjects(SentinelUserPrincipal principal) {
        if (tenantAccessService.isGlobalAdminSession(principal)) {
            return projectRepository.findAll().stream()
                    .map(ProjectGovernanceService::toProjectSummary)
                    .toList();
        }
        List<Long> orgIds = tenantAccessService.resolveReadableOrganizationIds(principal);
        if (orgIds.isEmpty()) {
            return List.of();
        }
        return projectRepository.findByOrganizationIdIn(orgIds).stream()
                .filter(p -> !principal.isApiKeyAuthenticated()
                        || principal.getScopedProjectId() == null
                        || principal.getScopedProjectId().equals(p.getId()))
                .map(ProjectGovernanceService::toProjectSummary)
                .toList();
    }

    @Transactional(readOnly = true)
    public List<ProjectSummary> listOrganizationProjects(String orgSlug, SentinelUserPrincipal principal) {
        OrganizationEntity org = tenantAccessService.findOrganizationOrThrow(orgSlug);
        tenantAccessService.requireOrgRead(org, principal);
        return projectRepository.findByOrganizationId(org.getId()).stream()
                .filter(p -> !principal.isApiKeyAuthenticated()
                        || principal.getScopedProjectId() == null
                        || principal.getScopedProjectId().equals(p.getId()))
                .map(ProjectGovernanceService::toProjectSummary)
                .toList();
    }

    @Transactional(readOnly = true)
    public ProjectSummary getProject(String projectKey, SentinelUserPrincipal principal) {
        ProjectEntity project = findProjectOrThrow(projectKey);
        tenantAccessService.requireProjectRead(project, principal);
        return toProjectSummary(project);
    }

    @Transactional
    public ProjectSummary createProject(
            CreateProjectRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        return createProject(request.organizationSlug(), request, principal, ipAddress);
    }

    @Transactional
    public ProjectSummary createProject(
            String overrideOrgSlug,
            CreateProjectRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        String key = request.projectKey().trim().toUpperCase(Locale.ROOT);
        if (projectRepository.findByProjectKey(key).isPresent()) {
            throw new ConflictException("Project key already exists: " + key);
        }

        String requestedSlug = (overrideOrgSlug != null && !overrideOrgSlug.isBlank())
                ? overrideOrgSlug
                : request.organizationSlug();
        OrganizationEntity org = tenantAccessService.resolveOrganizationForProjectCreate(principal, requestedSlug);
        UserEntity owner = userRepository.findById(principal.getUserId())
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        ProjectEntity project = new ProjectEntity();
        project.setOrganization(org);
        project.setProjectKey(key);
        project.setName(request.name().trim());
        project.setDescription(request.description() != null ? request.description().trim() : null);
        project.setOwner(owner);
        if (request.environment() != null && !request.environment().isBlank()) {
            project.setEnvironment(request.environment().trim().toUpperCase(Locale.ROOT));
        }

        ProjectEntity saved = projectRepository.saveAndFlush(project);
        auditService.record(
                owner, owner.getUsername(), "PROJECT_CREATE", "PROJECT", String.valueOf(saved.getId()),
                "SUCCESS", ipAddress, Map.of(
                        "projectKey", key,
                        "organizationSlug", org.getSlug(),
                        "environment", saved.getEnvironment()));
        return toProjectSummary(saved);
    }

    @Transactional(readOnly = true)
    public List<AssetSummary> listProjectAssets(String projectKey, SentinelUserPrincipal principal) {
        ProjectEntity project = findProjectOrThrow(projectKey);
        tenantAccessService.requireProjectRead(project, principal);
        return assetRepository.findByProjectId(project.getId()).stream()
                .map(ProjectGovernanceService::toAssetSummary)
                .toList();
    }

    @Transactional
    public AssetSummary registerAsset(
            String projectKey,
            RegisterAssetRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        ProjectEntity project = findProjectOrThrow(projectKey);
        tenantAccessService.requireProjectWrite(project, principal);
        UserEntity actor = userRepository.findById(principal.getUserId())
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        String normalizedTarget = request.baseUrlOrHost().trim();
        targetScopeService.validateCandidateTarget(normalizedTarget, request.assetType());
        if (assetRepository.findByProjectIdAndBaseUrlOrHostIgnoreCase(project.getId(), normalizedTarget).isPresent()) {
            throw new ConflictException("Asset target already registered for project "
                    + project.getProjectKey() + ": " + normalizedTarget);
        }

        String normalizedRepoUrl = sanitizeRepositoryUrl(request.repositoryUrl());
        if (normalizedRepoUrl == null
                && "REPOSITORY".equalsIgnoreCase(request.assetType())
                && (normalizedTarget.toLowerCase(Locale.ROOT).startsWith("http://")
                || normalizedTarget.toLowerCase(Locale.ROOT).startsWith("https://"))) {
            normalizedRepoUrl = normalizedTarget;
        }
        if (normalizedRepoUrl != null) {
            targetScopeService.validateCandidateTarget(normalizedRepoUrl, "REPOSITORY");
        }
        String method = (request.verificationMethod() != null && !request.verificationMethod().isBlank())
                ? request.verificationMethod().trim().toUpperCase(Locale.ROOT)
                : "ADMIN_APPROVAL";

        // Security invariant: newly registered assets always start unauthorized until verified or admin-approved.
        AssetEntity asset = new AssetEntity();
        asset.setProject(project);
        asset.setName(request.name().trim());
        asset.setAssetType(request.assetType().trim().toUpperCase(Locale.ROOT));
        asset.setBaseUrlOrHost(normalizedTarget);
        asset.setAuthorized(false);
        asset.setAuthorizationRef(null);
        asset.setRepositoryUrl(normalizedRepoUrl);
        asset.setVerificationMethod(method);
        if (request.agentId() != null && !request.agentId().isBlank()) {
            asset.setAgentId(request.agentId().trim());
        }
        if (request.criticality() != null && !request.criticality().isBlank()) {
            asset.setCriticality(request.criticality().trim().toUpperCase(Locale.ROOT));
        }

        AssetEntity saved = assetRepository.saveAndFlush(asset);
        auditService.record(
                actor, actor.getUsername(), "ASSET_REGISTER", "ASSET", String.valueOf(saved.getId()),
                "SUCCESS", ipAddress, Map.of(
                        "projectKey", project.getProjectKey(),
                        "target", normalizedTarget,
                        "verificationMethod", method,
                        "authorized", false));
        syncAssetGraphQuietly(project, saved);
        return toAssetSummary(saved);
    }

    @Transactional
    public VerificationChallengeResponse requestVerificationChallenge(
            String projectKey,
            Long assetId,
            VerificationChallengeRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        ProjectEntity project = findProjectOrThrow(projectKey);
        tenantAccessService.requireProjectWrite(project, principal);
        AssetEntity asset = findAssetOrThrow(project, assetId);
        targetScopeService.validateCandidateTarget(asset.getBaseUrlOrHost(), asset.getAssetType());

        String method = request.verificationMethod().trim().toUpperCase(Locale.ROOT);
        if ("LOCAL_LAB".equals(method) && !targetScopeService.isLoopbackTarget(asset.getBaseUrlOrHost())) {
            throw new ScopeViolationException(
                    "LOCAL_LAB verification is restricted to localhost / 127.0.0.1 targets");
        }
        if ("GITHUB_APP".equals(method) && (asset.getRepositoryUrl() == null || asset.getRepositoryUrl().isBlank())) {
            throw new IllegalArgumentException("GITHUB_APP verification requires repositoryUrl on the asset");
        }

        byte[] tokenBytes = new byte[16];
        secureRandom.nextBytes(tokenBytes);
        String token = "sentinelx-verify-" + HexFormat.of().formatHex(tokenBytes);

        asset.setVerificationMethod(method);
        asset.setVerificationToken(token);
        AssetEntity saved = assetRepository.saveAndFlush(asset);

        UserEntity actor = userRepository.findById(principal.getUserId()).orElse(null);
        auditService.record(
                actor, principal.getUsername(), "ASSET_VERIFICATION_CHALLENGE", "ASSET", String.valueOf(saved.getId()),
                "SUCCESS", ipAddress, Map.of("projectKey", project.getProjectKey(), "verificationMethod", method));

        return new VerificationChallengeResponse(
                saved.getId(),
                project.getProjectKey(),
                method,
                token,
                buildChallengeInstructions(method, saved.getBaseUrlOrHost(), saved.getRepositoryUrl(), token));
    }

    @Transactional(noRollbackFor = ScopeViolationException.class)
    public AssetSummary verifyAssetOwnership(
            String projectKey,
            Long assetId,
            VerifyAssetOwnershipRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        ProjectEntity project = findProjectOrThrow(projectKey);
        tenantAccessService.requireProjectWrite(project, principal);
        AssetEntity asset = findAssetOrThrow(project, assetId);
        UserEntity actor = userRepository.findById(principal.getUserId())
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        if (asset.getVerificationToken() == null || asset.getVerificationToken().isBlank()) {
            throw new IllegalArgumentException(
                    "No active verification challenge exists. Request a verification challenge first.");
        }
        if ("LOCAL_LAB".equals(asset.getVerificationMethod())
                && !targetScopeService.isLoopbackTarget(asset.getBaseUrlOrHost())) {
            throw new ScopeViolationException(
                    "LOCAL_LAB verification is restricted to localhost / 127.0.0.1 targets");
        }

        byte[] expected = asset.getVerificationToken().getBytes(StandardCharsets.UTF_8);
        byte[] provided = request.verificationToken().trim().getBytes(StandardCharsets.UTF_8);
        if (!MessageDigest.isEqual(expected, provided)) {
            auditService.recordGuaranteed(
                    actor, actor.getUsername(), "ASSET_VERIFICATION", "ASSET", String.valueOf(asset.getId()),
                    "DENIED", ipAddress, Map.of("projectKey", project.getProjectKey(), "reason", "TOKEN_MISMATCH"));
            throw new ScopeViolationException("Ownership verification failed: verification token mismatch");
        }
        try {
            ownershipProofVerifier.verifyExternalProof(
                    asset, asset.getVerificationMethod(), asset.getVerificationToken());
        } catch (ScopeViolationException ex) {
            auditService.recordGuaranteed(
                    actor, actor.getUsername(), "ASSET_VERIFICATION", "ASSET", String.valueOf(asset.getId()),
                    "DENIED", ipAddress, Map.of(
                            "projectKey", project.getProjectKey(),
                            "reason", "EXTERNAL_PROOF_FAILED",
                            "verificationMethod", String.valueOf(asset.getVerificationMethod())));
            throw ex;
        }

        Instant now = Instant.now();
        String shortRef = "VERIFIED:" + asset.getVerificationMethod() + ":"
                + asset.getVerificationToken().substring(0, Math.min(24, asset.getVerificationToken().length()));
        asset.setVerifiedAt(now);
        asset.setAuthorized(true);
        asset.setAuthorizationRef(shortRef);
        asset.setAuthorizedBy(actor);
        asset.setAuthorizedAt(now);

        AssetEntity saved = assetRepository.saveAndFlush(asset);
        auditService.record(
                actor, actor.getUsername(), "ASSET_SELF_VERIFIED", "ASSET", String.valueOf(saved.getId()),
                "SUCCESS", ipAddress, Map.of(
                        "projectKey", project.getProjectKey(),
                        "verificationMethod", saved.getVerificationMethod(),
                        "authorizationRef", shortRef));
        refreshAllowlistCache(project);
        syncAssetGraphQuietly(project, saved);
        return toAssetSummary(saved);
    }

    @Transactional
    public AssetSummary authorizeAsset(
            String projectKey,
            Long assetId,
            String authorizationRef,
            SentinelUserPrincipal admin,
            String ipAddress) {
        ProjectEntity project = findProjectOrThrow(projectKey);
        AssetEntity asset = findAssetOrThrow(project, assetId);
        UserEntity approver = userRepository.findById(admin.getUserId())
                .orElseThrow(() -> new ResourceNotFoundException("Admin user not found"));

        String ref = authorizationRef.trim();
        asset.setAuthorized(true);
        asset.setAuthorizationRef(ref);
        asset.setAuthorizedBy(approver);
        asset.setAuthorizedAt(Instant.now());

        AssetEntity saved = assetRepository.saveAndFlush(asset);
        auditService.record(
                approver, approver.getUsername(), "ASSET_AUTHORIZED", "ASSET", String.valueOf(saved.getId()),
                "SUCCESS", ipAddress, Map.of("projectKey", project.getProjectKey(),
                        "target", saved.getBaseUrlOrHost(), "authorizationRef", ref));
        refreshAllowlistCache(project);
        syncAssetGraphQuietly(project, saved);
        return toAssetSummary(saved);
    }

    @Transactional
    public AssetSummary revokeAssetAuthorization(
            String projectKey,
            Long assetId,
            SentinelUserPrincipal admin,
            String ipAddress) {
        ProjectEntity project = findProjectOrThrow(projectKey);
        AssetEntity asset = findAssetOrThrow(project, assetId);
        UserEntity actor = userRepository.findById(admin.getUserId())
                .orElseThrow(() -> new ResourceNotFoundException("Admin user not found"));

        asset.setAuthorized(false);
        asset.setAuthorizationRef(null);
        asset.setAuthorizedBy(null);
        asset.setAuthorizedAt(null);
        asset.setVerifiedAt(null);

        AssetEntity saved = assetRepository.saveAndFlush(asset);
        auditService.record(
                actor, actor.getUsername(), "ASSET_AUTHORIZATION_REVOKED", "ASSET", String.valueOf(saved.getId()),
                "SUCCESS", ipAddress, Map.of("projectKey", project.getProjectKey(),
                        "target", saved.getBaseUrlOrHost()));
        refreshAllowlistCache(project);
        syncAssetGraphQuietly(project, saved);
        return toAssetSummary(saved);
    }

    @Transactional(readOnly = true)
    public AllowlistResponse getProjectAllowlist(String projectKey, SentinelUserPrincipal principal) {
        ProjectEntity project = findProjectOrThrow(projectKey);
        tenantAccessService.requireProjectRead(project, principal);
        List<String> targets = redisStateService.getCachedAllowlist(project.getProjectKey())
                .orElseGet(() -> {
                    List<String> dbTargets = assetRepository.findByProjectIdAndAuthorizedTrue(project.getId())
                            .stream()
                            .map(AssetEntity::getBaseUrlOrHost)
                            .toList();
                    redisStateService.cacheAllowlist(project.getProjectKey(), dbTargets);
                    return dbTargets;
                });
        return new AllowlistResponse(project.getProjectKey(), targets, targetScopeService.isStrictAllowlist());
    }

    @Transactional(noRollbackFor = ScopeViolationException.class)
    public ScopeValidationResponse validateProjectScope(
            String projectKey,
            String targetUrl,
            SentinelUserPrincipal principal,
            String ipAddress) {
        ProjectEntity project = findProjectOrThrow(projectKey);
        tenantAccessService.requireProjectWrite(project, principal);
        return targetScopeService.assertAuthorized(targetUrl, project.getProjectKey(), principal, ipAddress);
    }

    private void refreshAllowlistCache(ProjectEntity project) {
        List<String> targets = assetRepository.findByProjectIdAndAuthorizedTrue(project.getId())
                .stream()
                .map(AssetEntity::getBaseUrlOrHost)
                .toList();
        redisStateService.cacheAllowlist(project.getProjectKey(), targets);
    }

    private void syncAssetGraphQuietly(ProjectEntity project, AssetEntity asset) {
        try {
            assetGraphService.upsertApplicationAndAsset(
                    project.getProjectKey(),
                    project.getName(),
                    "ASSET-" + asset.getId(),
                    asset.getBaseUrlOrHost(),
                    asset.isAuthorized());
        } catch (RuntimeException ex) {
            log.debug("Neo4j asset graph sync skipped for asset {}: {}", asset.getId(), ex.getMessage());
        }
    }

    private ProjectEntity findProjectOrThrow(String projectKey) {
        String key = projectKey.trim().toUpperCase(Locale.ROOT);
        return projectRepository.findByProjectKey(key)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found: " + key));
    }

    private AssetEntity findAssetOrThrow(ProjectEntity project, Long assetId) {
        return assetRepository.findByIdAndProjectId(assetId, project.getId())
                .orElseThrow(() -> new ResourceNotFoundException(
                        "Asset " + assetId + " not found in project " + project.getProjectKey()));
    }

    private static String sanitizeRepositoryUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return null;
        }
        String trimmed = rawUrl.trim();
        URI uri;
        try {
            uri = URI.create(trimmed);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Malformed repositoryUrl");
        }
        String scheme = uri.getScheme();
        if (scheme == null || (!scheme.equalsIgnoreCase("https") && !scheme.equalsIgnoreCase("http"))) {
            throw new IllegalArgumentException("repositoryUrl must use https or http");
        }
        if (uri.getRawUserInfo() != null) {
            throw new ScopeViolationException("repositoryUrl must not contain embedded credentials");
        }
        return trimmed;
    }

    private static String buildChallengeInstructions(
            String method,
            String baseUrlOrHost,
            String repositoryUrl,
            String token) {
        return switch (method) {
            case "HTTP_WELL_KNOWN" -> "Publish " + token + " at " + baseUrlOrHost
                    + "/.well-known/sentinelx-verification.txt and submit the token to verify.";
            case "DNS_TXT" -> "Create DNS TXT record _sentinelx-challenge with value '" + token + "' and verify.";
            case "GITHUB_APP" -> "Add .sentinelx-verify containing '" + token + "' to "
                    + (repositoryUrl != null ? repositoryUrl : "your repository") + " and verify.";
            case "AGENT_TOKEN" -> "Configure self-hosted SentinelX agent with SENTINELX_VERIFY_TOKEN=" + token
                    + " and verify.";
            default -> "Confirm loopback lab ownership token '" + token + "' for local target " + baseUrlOrHost + ".";
        };
    }

    public TargetDiscoverySummary discoverPreviewStack(
            String projectKey,
            String rawTargetUrl,
            boolean hasRepositoryUrl,
            SentinelUserPrincipal principal,
            String ipAddress) {
        ProjectEntity project = findProjectOrThrow(projectKey);
        String targetUrl = normalizeTargetDiscoveryUrl(rawTargetUrl);
        targetScopeService.assertAuthorized(targetUrl, project.getProjectKey(), principal, ipAddress);
        return executeTargetDiscovery(project, null, targetUrl, hasRepositoryUrl);
    }

    public TargetDiscoverySummary discoverAssetStack(
            String projectKey,
            Long assetId,
            SentinelUserPrincipal principal,
            String ipAddress) {
        ProjectEntity project = findProjectOrThrow(projectKey);
        AssetEntity asset = findAssetOrThrow(project, assetId);
        String targetUrl = normalizeTargetDiscoveryUrl(asset.getBaseUrlOrHost());
        targetScopeService.assertAuthorized(targetUrl, project.getProjectKey(), principal, ipAddress);
        boolean hasRepo = asset.getRepositoryUrl() != null && !asset.getRepositoryUrl().isBlank();
        return executeTargetDiscovery(project, asset.getId(), targetUrl, hasRepo);
    }

    private TargetDiscoverySummary executeTargetDiscovery(
            ProjectEntity project,
            Long assetId,
            String targetUrl,
            boolean hasRepositoryUrl) {
        if (securityEngineClient == null) {
            throw new IllegalStateException("SecurityEngineClient is not configured for target discovery");
        }
        String normalizedProjectKey = project.getProjectKey();
        List<String> authorizedTargets = assetRepository.findByProjectIdAndAuthorizedTrue(project.getId())
                .stream()
                .map(AssetEntity::getBaseUrlOrHost)
                .toList();
        SecurityEngineClient.TargetDiscoveryResponse response = securityEngineClient.discoverTarget(
                targetUrl, authorizedTargets, hasRepositoryUrl);
        return new TargetDiscoverySummary(
                normalizedProjectKey,
                assetId,
                response.targetUrl(),
                response.reachable(),
                response.httpStatus(),
                response.pageTitle(),
                response.detectedStack() == null ? List.of() : response.detectedStack(),
                response.discoveredRoutes() == null ? List.of() : response.discoveredRoutes(),
                response.apiEndpoints() == null ? List.of() : response.apiEndpoints(),
                response.forms() == null ? 0 : response.forms().size(),
                response.authDetected(),
                response.authSignals() == null ? List.of() : response.authSignals(),
                response.recommendedMode(),
                response.recommendedCategories() == null ? List.of() : response.recommendedCategories(),
                response.limitations() == null ? List.of() : response.limitations());
    }

    private static String normalizeTargetDiscoveryUrl(String raw) {
        String trimmed = raw == null ? "" : raw.trim();
        if (trimmed.contains("://")) {
            return trimmed;
        }
        return "http://" + trimmed;
    }

    private static ProjectSummary toProjectSummary(ProjectEntity project) {
        return new ProjectSummary(
                project.getId(),
                project.getProjectKey(),
                project.getOrganization() != null ? project.getOrganization().getSlug() : null,
                project.getName(),
                project.getDescription(),
                project.getEnvironment(),
                project.getStatus(),
                project.getOwner().getUsername(),
                project.getCreatedAt());
    }

    private static AssetSummary toAssetSummary(AssetEntity asset) {
        return new AssetSummary(
                asset.getId(),
                asset.getProject().getProjectKey(),
                asset.getName(),
                asset.getAssetType(),
                asset.getBaseUrlOrHost(),
                asset.isAuthorized(),
                asset.getAuthorizationRef(),
                asset.getAuthorizedBy() != null ? asset.getAuthorizedBy().getUsername() : null,
                asset.getAuthorizedAt(),
                asset.getCriticality(),
                asset.getRepositoryUrl(),
                asset.getVerificationMethod(),
                asset.getVerificationToken(),
                asset.getVerifiedAt(),
                asset.getAgentId(),
                asset.getCreatedAt());
    }
}

