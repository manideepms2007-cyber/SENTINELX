package com.sentinelx.orchestration;

import com.sentinelx.authentication.AuditService;
import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.authentication.TenantAccessService;
import com.sentinelx.common.ResourceNotFoundException;
import com.sentinelx.common.ScopeViolationException;
import com.sentinelx.orchestration.dto.AssessmentDtos;
import com.sentinelx.orchestration.dto.AssessmentDtos.AssessmentSummary;
import com.sentinelx.orchestration.dto.AssessmentDtos.CreateAssessmentRequest;
import com.sentinelx.persistence.entity.ApiKeyEntity;
import com.sentinelx.persistence.entity.AssessmentEntity;
import com.sentinelx.persistence.entity.AssetEntity;
import com.sentinelx.persistence.entity.ProjectEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.redis.RedisStateService;
import com.sentinelx.persistence.repository.ApiKeyRepository;
import com.sentinelx.persistence.repository.AssessmentRepository;
import com.sentinelx.persistence.repository.AssetRepository;
import com.sentinelx.persistence.repository.ProjectRepository;
import com.sentinelx.persistence.repository.UserRepository;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Orchestrates unified Black-box, White-box, Full, and Retest assessments for tenant applications.
 */
@Service
public class AssessmentService {

    private static final Set<String> ALLOWED_CATEGORY_SET = Set.copyOf(AssessmentDtos.CANONICAL_CATEGORIES);

    private final AssessmentRepository assessmentRepository;
    private final ProjectRepository projectRepository;
    private final AssetRepository assetRepository;
    private final UserRepository userRepository;
    private final ApiKeyRepository apiKeyRepository;
    private final TenantAccessService tenantAccessService;
    private final TargetScopeService targetScopeService;
    private final RedisStateService redisStateService;
    private final AuditService auditService;

    public AssessmentService(
            AssessmentRepository assessmentRepository,
            ProjectRepository projectRepository,
            AssetRepository assetRepository,
            UserRepository userRepository,
            ApiKeyRepository apiKeyRepository,
            TenantAccessService tenantAccessService,
            TargetScopeService targetScopeService,
            RedisStateService redisStateService,
            AuditService auditService) {
        this.assessmentRepository = assessmentRepository;
        this.projectRepository = projectRepository;
        this.assetRepository = assetRepository;
        this.userRepository = userRepository;
        this.apiKeyRepository = apiKeyRepository;
        this.tenantAccessService = tenantAccessService;
        this.targetScopeService = targetScopeService;
        this.redisStateService = redisStateService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public List<AssessmentSummary> listProjectAssessments(
            String projectKey,
            SentinelUserPrincipal principal) {
        ProjectEntity project = findProjectOrThrow(projectKey);
        tenantAccessService.requireProjectRead(project, principal);
        return assessmentRepository.findByProjectIdOrderByCreatedAtDesc(project.getId()).stream()
                .map(AssessmentService::toSummary)
                .toList();
    }

    @Transactional(readOnly = true)
    public AssessmentSummary getAssessment(String assessmentKey, SentinelUserPrincipal principal) {
        AssessmentEntity assessment = findAssessmentOrThrow(assessmentKey);
        tenantAccessService.requireProjectRead(assessment.getProject(), principal);
        return toSummary(assessment);
    }

    @Transactional(noRollbackFor = ScopeViolationException.class)
    public AssessmentSummary createAssessment(
            String projectKey,
            CreateAssessmentRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        ProjectEntity project = findProjectOrThrow(projectKey);
        tenantAccessService.requireProjectAssess(project, principal);

        AssetEntity asset = assetRepository.findByIdAndProjectId(request.assetId(), project.getId())
                .orElseThrow(() -> new ResourceNotFoundException(
                        "Asset " + request.assetId() + " not found in project " + project.getProjectKey()));

        String mode = request.mode().trim().toUpperCase(Locale.ROOT);
        List<String> categories = resolveCategories(request.fullAssessment(), request.categories());
        String triggerSource = resolveTriggerSource(request.triggerSource(), principal);
        return launchAssessmentInternal(project, asset, mode, categories, triggerSource, null, principal, ipAddress);
    }

    @Transactional(noRollbackFor = ScopeViolationException.class)
    public AssessmentSummary retestAssessment(
            String assessmentKey,
            SentinelUserPrincipal principal,
            String ipAddress) {
        AssessmentEntity parent = findAssessmentOrThrow(assessmentKey);
        ProjectEntity project = parent.getProject();
        tenantAccessService.requireProjectAssess(project, principal);

        AssetEntity asset = parent.getAsset();
        return launchAssessmentInternal(
                project,
                asset,
                parent.getMode(),
                List.copyOf(parent.getCategoriesJson()),
                "RETEST",
                parent,
                principal,
                ipAddress);
    }

    private AssessmentSummary launchAssessmentInternal(
            ProjectEntity project,
            AssetEntity asset,
            String mode,
            List<String> categories,
            String triggerSource,
            AssessmentEntity parentAssessment,
            SentinelUserPrincipal principal,
            String ipAddress) {
        UserEntity actor = userRepository.findById(principal.getUserId())
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        if (!asset.isAuthorized() || asset.getAuthorizationRef() == null || asset.getAuthorizationRef().isBlank()) {
            auditService.recordGuaranteed(
                    actor,
                    actor.getUsername(),
                    "ASSESSMENT_BLOCKED",
                    "ASSET",
                    String.valueOf(asset.getId()),
                    "DENIED",
                    ipAddress,
                    Map.of("projectKey", project.getProjectKey(), "reason", "ASSET_NOT_AUTHORIZED"));
            throw new ScopeViolationException(
                    "Target asset '" + asset.getName() + "' must be verified or authorized before starting an assessment");
        }

        if ("WHITE_BOX".equals(mode) && (asset.getRepositoryUrl() == null || asset.getRepositoryUrl().isBlank())) {
            throw new IllegalArgumentException(
                    "WHITE_BOX assessment requires a configured repositoryUrl on asset " + asset.getId());
        }

        if ("BLACK_BOX".equals(mode) || "FULL".equals(mode)) {
            targetScopeService.assertAuthorized(asset.getBaseUrlOrHost(), project.getProjectKey(), principal, ipAddress);
        }

        ApiKeyEntity apiKey = principal.isApiKeyAuthenticated()
                ? apiKeyRepository.findById(principal.getApiKeyId()).orElse(null)
                : null;

        String assessmentKey = "ASM-" + UUID.randomUUID().toString()
                .replace("-", "")
                .substring(0, 10)
                .toUpperCase(Locale.ROOT);

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("totalCategories", categories.size());
        summary.put("plannedEngines", plannedEnginesFor(mode, asset.getRepositoryUrl()));
        summary.put("verificationMethod", asset.getVerificationMethod());
        if (parentAssessment != null) {
            summary.put("retestOf", parentAssessment.getAssessmentKey());
        }

        AssessmentEntity entity = new AssessmentEntity();
        entity.setOrganization(project.getOrganization());
        entity.setProject(project);
        entity.setAsset(asset);
        entity.setAssessmentKey(assessmentKey);
        entity.setMode(mode);
        entity.setCategoriesJson(categories);
        entity.setStatus("QUEUED");
        entity.setTriggerSource(triggerSource);
        entity.setParentAssessment(parentAssessment);
        entity.setTriggeredBy(actor);
        entity.setCreatedByKey(apiKey);
        entity.setSummaryJson(summary);

        AssessmentEntity saved = assessmentRepository.saveAndFlush(entity);
        redisStateService.setAssessmentState(
                saved.getAssessmentKey(),
                saved.getStatus(),
                saved.getMode(),
                categories.size(),
                project.getProjectKey());

        auditService.record(
                actor,
                actor.getUsername(),
                parentAssessment != null ? "ASSESSMENT_RETEST_CREATED" : "ASSESSMENT_CREATED",
                "ASSESSMENT",
                saved.getAssessmentKey(),
                "SUCCESS",
                ipAddress,
                Map.of(
                        "projectKey", project.getProjectKey(),
                        "assetId", asset.getId(),
                        "mode", mode,
                        "categoriesCount", categories.size(),
                        "triggerSource", triggerSource));
        return toSummary(saved);
    }

    private ProjectEntity findProjectOrThrow(String projectKey) {
        String key = projectKey.trim().toUpperCase(Locale.ROOT);
        return projectRepository.findByProjectKey(key)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found: " + key));
    }

    private AssessmentEntity findAssessmentOrThrow(String assessmentKey) {
        String normalized = assessmentKey.trim().toUpperCase(Locale.ROOT);
        return assessmentRepository.findByAssessmentKey(normalized)
                .orElseThrow(() -> new ResourceNotFoundException("Assessment not found: " + normalized));
    }

    private static List<String> resolveCategories(boolean fullAssessment, List<String> requested) {
        if (fullAssessment) {
            return AssessmentDtos.CANONICAL_CATEGORIES;
        }
        if (requested == null || requested.isEmpty()) {
            throw new IllegalArgumentException(
                    "Select at least one testing category or enable fullAssessment");
        }
        List<String> normalized = requested.stream()
                .map(c -> c.trim().toUpperCase(Locale.ROOT))
                .filter(c -> !c.isEmpty())
                .distinct()
                .toList();
        if (normalized.isEmpty()) {
            throw new IllegalArgumentException(
                    "Select at least one testing category or enable fullAssessment");
        }
        for (String category : normalized) {
            if (!ALLOWED_CATEGORY_SET.contains(category)) {
                throw new IllegalArgumentException("Unsupported testing category: " + category);
            }
        }
        return normalized;
    }

    private static String resolveTriggerSource(String requested, SentinelUserPrincipal principal) {
        if (requested != null && !requested.isBlank()) {
            return requested.trim().toUpperCase(Locale.ROOT);
        }
        return principal.isApiKeyAuthenticated() ? "REST_API" : "DASHBOARD";
    }

    private static List<String> plannedEnginesFor(String mode, String repositoryUrl) {
        return switch (mode) {
            case "WHITE_BOX" -> List.of("SECURITY_ENGINE_SAST", "DEPENDENCY_SCA", "AI_CODE_TRIAGE");
            case "FULL" -> (repositoryUrl != null && !repositoryUrl.isBlank())
                    ? List.of("QA_ENGINE_PLAYWRIGHT", "API_ENGINE", "SECURITY_ENGINE_DAST",
                            "SECURITY_ENGINE_SAST", "DEPENDENCY_SCA", "AI_CORRELATION_ENGINE")
                    : List.of("QA_ENGINE_PLAYWRIGHT", "API_ENGINE", "SECURITY_ENGINE_DAST", "AI_CORRELATION_ENGINE");
            default -> List.of("QA_ENGINE_PLAYWRIGHT", "API_ENGINE", "SECURITY_ENGINE_DAST");
        };
    }

    public static AssessmentSummary toSummary(AssessmentEntity entity) {
        return new AssessmentSummary(
                entity.getId(),
                entity.getAssessmentKey(),
                entity.getOrganization() != null ? entity.getOrganization().getSlug() : null,
                entity.getProject().getProjectKey(),
                entity.getAsset().getId(),
                entity.getAsset().getName(),
                entity.getAsset().getBaseUrlOrHost(),
                entity.getAsset().getRepositoryUrl(),
                entity.getMode(),
                List.copyOf(entity.getCategoriesJson()),
                entity.getStatus(),
                entity.getTriggerSource(),
                entity.getParentAssessment() != null ? entity.getParentAssessment().getAssessmentKey() : null,
                entity.getTriggeredBy() != null ? entity.getTriggeredBy().getUsername() : null,
                Collections.unmodifiableMap(new LinkedHashMap<>(entity.getSummaryJson())),
                entity.getStartedAt(),
                entity.getCompletedAt(),
                entity.getCreatedAt());
    }
}

