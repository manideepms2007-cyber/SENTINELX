package com.sentinelx.orchestration;

import com.sentinelx.authentication.AuditService;
import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.common.ConflictException;
import com.sentinelx.common.ResourceNotFoundException;
import com.sentinelx.orchestration.dto.ScopeDtos.AllowlistResponse;
import com.sentinelx.orchestration.dto.ScopeDtos.AssetSummary;
import com.sentinelx.orchestration.dto.ScopeDtos.CreateProjectRequest;
import com.sentinelx.orchestration.dto.ScopeDtos.ProjectSummary;
import com.sentinelx.orchestration.dto.ScopeDtos.RegisterAssetRequest;
import com.sentinelx.persistence.entity.AssetEntity;
import com.sentinelx.persistence.entity.ProjectEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.graph.AssetGraphService;
import com.sentinelx.persistence.redis.RedisStateService;
import com.sentinelx.persistence.repository.AssetRepository;
import com.sentinelx.persistence.repository.ProjectRepository;
import com.sentinelx.persistence.repository.UserRepository;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Manages projects, target asset registration, admin authorization approvals/revocations,
 * and Redis allowlist caching.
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

    public ProjectGovernanceService(
            ProjectRepository projectRepository,
            AssetRepository assetRepository,
            UserRepository userRepository,
            RedisStateService redisStateService,
            AssetGraphService assetGraphService,
            AuditService auditService,
            TargetScopeService targetScopeService) {
        this.projectRepository = projectRepository;
        this.assetRepository = assetRepository;
        this.userRepository = userRepository;
        this.redisStateService = redisStateService;
        this.assetGraphService = assetGraphService;
        this.auditService = auditService;
        this.targetScopeService = targetScopeService;
    }

    @Transactional(readOnly = true)
    public List<ProjectSummary> listProjects() {
        return projectRepository.findAll().stream()
                .map(ProjectGovernanceService::toProjectSummary)
                .toList();
    }

    @Transactional(readOnly = true)
    public ProjectSummary getProject(String projectKey) {
        ProjectEntity project = findProjectOrThrow(projectKey);
        return toProjectSummary(project);
    }

    @Transactional
    public ProjectSummary createProject(
            CreateProjectRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        String key = request.projectKey().trim().toUpperCase(Locale.ROOT);
        if (projectRepository.findByProjectKey(key).isPresent()) {
            throw new ConflictException("Project key already exists: " + key);
        }
        UserEntity owner = userRepository.findById(principal.getUserId())
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        ProjectEntity project = new ProjectEntity();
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
                "SUCCESS", ipAddress, Map.of("projectKey", key, "environment", saved.getEnvironment()));
        return toProjectSummary(saved);
    }

    @Transactional(readOnly = true)
    public List<AssetSummary> listProjectAssets(String projectKey) {
        ProjectEntity project = findProjectOrThrow(projectKey);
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
        UserEntity actor = userRepository.findById(principal.getUserId())
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        String normalizedTarget = request.baseUrlOrHost().trim();
        if (assetRepository.findByProjectIdAndBaseUrlOrHostIgnoreCase(project.getId(), normalizedTarget).isPresent()) {
            throw new ConflictException("Asset target already registered for project "
                    + project.getProjectKey() + ": " + normalizedTarget);
        }

        // Security invariant: newly registered assets always start unauthorized until Admin approves.
        AssetEntity asset = new AssetEntity();
        asset.setProject(project);
        asset.setName(request.name().trim());
        asset.setAssetType(request.assetType().trim().toUpperCase(Locale.ROOT));
        asset.setBaseUrlOrHost(normalizedTarget);
        asset.setAuthorized(false);
        asset.setAuthorizationRef(null);
        if (request.criticality() != null && !request.criticality().isBlank()) {
            asset.setCriticality(request.criticality().trim().toUpperCase(Locale.ROOT));
        }

        AssetEntity saved = assetRepository.saveAndFlush(asset);
        syncAssetGraphQuietly(project, saved);
        auditService.record(
                actor, actor.getUsername(), "ASSET_REGISTER", "ASSET", String.valueOf(saved.getId()),
                "SUCCESS", ipAddress, Map.of("projectKey", project.getProjectKey(),
                        "target", normalizedTarget, "authorized", false));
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
        AssetEntity asset = assetRepository.findByIdAndProjectId(assetId, project.getId())
                .orElseThrow(() -> new ResourceNotFoundException(
                        "Asset " + assetId + " not found in project " + project.getProjectKey()));
        UserEntity approver = userRepository.findById(admin.getUserId())
                .orElseThrow(() -> new ResourceNotFoundException("Admin user not found"));

        String ref = authorizationRef.trim();
        asset.setAuthorized(true);
        asset.setAuthorizationRef(ref);
        asset.setAuthorizedBy(approver);
        asset.setAuthorizedAt(Instant.now());

        AssetEntity saved = assetRepository.saveAndFlush(asset);
        refreshAllowlistCache(project);
        syncAssetGraphQuietly(project, saved);

        auditService.record(
                approver, approver.getUsername(), "ASSET_AUTHORIZED", "ASSET", String.valueOf(saved.getId()),
                "SUCCESS", ipAddress, Map.of("projectKey", project.getProjectKey(),
                        "target", saved.getBaseUrlOrHost(), "authorizationRef", ref));
        return toAssetSummary(saved);
    }

    @Transactional
    public AssetSummary revokeAssetAuthorization(
            String projectKey,
            Long assetId,
            SentinelUserPrincipal admin,
            String ipAddress) {
        ProjectEntity project = findProjectOrThrow(projectKey);
        AssetEntity asset = assetRepository.findByIdAndProjectId(assetId, project.getId())
                .orElseThrow(() -> new ResourceNotFoundException(
                        "Asset " + assetId + " not found in project " + project.getProjectKey()));
        UserEntity actor = userRepository.findById(admin.getUserId())
                .orElseThrow(() -> new ResourceNotFoundException("Admin user not found"));

        asset.setAuthorized(false);
        asset.setAuthorizationRef(null);
        asset.setAuthorizedBy(null);
        asset.setAuthorizedAt(null);

        AssetEntity saved = assetRepository.saveAndFlush(asset);
        refreshAllowlistCache(project);
        syncAssetGraphQuietly(project, saved);

        auditService.record(
                actor, actor.getUsername(), "ASSET_AUTHORIZATION_REVOKED", "ASSET", String.valueOf(saved.getId()),
                "SUCCESS", ipAddress, Map.of("projectKey", project.getProjectKey(),
                        "target", saved.getBaseUrlOrHost()));
        return toAssetSummary(saved);
    }

    @Transactional(readOnly = true)
    public AllowlistResponse getProjectAllowlist(String projectKey) {
        ProjectEntity project = findProjectOrThrow(projectKey);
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

    private static ProjectSummary toProjectSummary(ProjectEntity project) {
        return new ProjectSummary(
                project.getId(),
                project.getProjectKey(),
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
                asset.getCreatedAt());
    }
}
