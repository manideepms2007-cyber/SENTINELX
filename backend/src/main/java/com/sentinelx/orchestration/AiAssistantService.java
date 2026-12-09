package com.sentinelx.orchestration;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sentinelx.authentication.AuditService;
import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.authentication.TenantAccessService;
import com.sentinelx.common.ResourceNotFoundException;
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
import com.sentinelx.persistence.entity.AiGeneratedTestSpecEntity;
import com.sentinelx.persistence.entity.AiRcaReportEntity;
import com.sentinelx.persistence.entity.AssessmentEntity;
import com.sentinelx.persistence.entity.AssetEntity;
import com.sentinelx.persistence.entity.BugReportEntity;
import com.sentinelx.persistence.entity.ProjectEntity;
import com.sentinelx.persistence.entity.TestCaseEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.entity.VulnerabilityEntity;
import com.sentinelx.persistence.repository.AiGeneratedTestSpecRepository;
import com.sentinelx.persistence.repository.AiRcaReportRepository;
import com.sentinelx.persistence.repository.AssessmentRepository;
import com.sentinelx.persistence.repository.AssetRepository;
import com.sentinelx.persistence.repository.BugReportRepository;
import com.sentinelx.persistence.repository.ProjectRepository;
import com.sentinelx.persistence.repository.TestCaseRepository;
import com.sentinelx.persistence.repository.TestExecutionRepository;
import com.sentinelx.persistence.repository.UserRepository;
import com.sentinelx.persistence.repository.VulnerabilityRepository;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Orchestrates tenant-isolated AI Threat Intelligence, Copilot Chat, Code Remediation, and Code Optimization.
 */
@Service
public class AiAssistantService {

    private final ProjectRepository projectRepository;
    private final AssetRepository assetRepository;
    private final AssessmentRepository assessmentRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final BugReportRepository bugReportRepository;
    private final TestCaseRepository testCaseRepository;
    private final TestExecutionRepository testExecutionRepository;
    private final AiRcaReportRepository aiRcaReportRepository;
    private final AiGeneratedTestSpecRepository aiGeneratedTestSpecRepository;
    private final UserRepository userRepository;
    private final TenantAccessService tenantAccessService;
    private final AuditService auditService;
    private final SecurityEngineClient securityEngineClient;
    private final ObjectMapper objectMapper;
    private final TransactionTemplate readOnlyTxTemplate;
    private final TransactionTemplate writeTxTemplate;

    public AiAssistantService(
            ProjectRepository projectRepository,
            AssetRepository assetRepository,
            AssessmentRepository assessmentRepository,
            VulnerabilityRepository vulnerabilityRepository,
            BugReportRepository bugReportRepository,
            UserRepository userRepository,
            TenantAccessService tenantAccessService,
            AuditService auditService,
            SecurityEngineClient securityEngineClient) {
        this(projectRepository, assetRepository, assessmentRepository, vulnerabilityRepository,
                bugReportRepository, null, null, null, null, userRepository, tenantAccessService,
                auditService, securityEngineClient, new ObjectMapper(), null);
    }

    @Autowired
    public AiAssistantService(
            ProjectRepository projectRepository,
            AssetRepository assetRepository,
            AssessmentRepository assessmentRepository,
            VulnerabilityRepository vulnerabilityRepository,
            BugReportRepository bugReportRepository,
            TestCaseRepository testCaseRepository,
            TestExecutionRepository testExecutionRepository,
            AiRcaReportRepository aiRcaReportRepository,
            AiGeneratedTestSpecRepository aiGeneratedTestSpecRepository,
            UserRepository userRepository,
            TenantAccessService tenantAccessService,
            AuditService auditService,
            SecurityEngineClient securityEngineClient,
            ObjectMapper objectMapper,
            PlatformTransactionManager transactionManager) {
        this.projectRepository = projectRepository;
        this.assetRepository = assetRepository;
        this.assessmentRepository = assessmentRepository;
        this.vulnerabilityRepository = vulnerabilityRepository;
        this.bugReportRepository = bugReportRepository;
        this.testCaseRepository = testCaseRepository;
        this.testExecutionRepository = testExecutionRepository;
        this.aiRcaReportRepository = aiRcaReportRepository;
        this.aiGeneratedTestSpecRepository = aiGeneratedTestSpecRepository;
        this.userRepository = userRepository;
        this.tenantAccessService = tenantAccessService;
        this.auditService = auditService;
        this.securityEngineClient = securityEngineClient;
        this.objectMapper = objectMapper;
        if (transactionManager != null) {
            TransactionTemplate readTmpl = new TransactionTemplate(transactionManager);
            readTmpl.setReadOnly(true);
            readTmpl.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRED);
            this.readOnlyTxTemplate = readTmpl;
            TransactionTemplate writeTmpl = new TransactionTemplate(transactionManager);
            writeTmpl.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRED);
            this.writeTxTemplate = writeTmpl;
        } else {
            this.readOnlyTxTemplate = null;
            this.writeTxTemplate = null;
        }
    }

    public AiThreatResponse analyzeProjectThreats(
            String projectKey,
            ThreatAnalyzeRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        PreparedAiPayload prepared = readInTx(() -> {
            ProjectEntity project = loadAuthorizedProject(projectKey, principal);
            List<VulnerabilityEntity> vulns = request != null && request.vulnerabilityId() != null
                    ? List.of(loadProjectVulnOrThrow(request.vulnerabilityId(), project))
                    : vulnerabilityRepository.findByProjectIdOrderByDetectedAtDesc(project.getId());
            List<BugReportEntity> bugs =
                    bugReportRepository.findByProjectIdOrderByCreatedAtDesc(project.getId());
            List<AssessmentEntity> assessments =
                    assessmentRepository.findByProjectIdOrderByCreatedAtDesc(project.getId());

            String targetUrl = request != null && request.targetUrl() != null && !request.targetUrl().isBlank()
                    ? request.targetUrl().trim()
                    : resolveDefaultTargetUrl(project, assessments);

            Map<String, Object> workerPayload = new LinkedHashMap<>();
            workerPayload.put("project_key", project.getProjectKey());
            if (targetUrl != null) {
                workerPayload.put("target_url", targetUrl);
            }
            workerPayload.put("vulnerabilities", serializeVulnerabilities(vulns));
            workerPayload.put("bugs", serializeBugs(bugs));
            workerPayload.put("assessments", serializeAssessments(assessments));
            if (request != null && request.codeSnippet() != null && !request.codeSnippet().isBlank()) {
                workerPayload.put("code_snippet", request.codeSnippet());
            }
            return new PreparedAiPayload(project.getProjectKey(), workerPayload);
        });

        AiThreatResponse response = securityEngineClient.analyzeThreats(prepared.workerPayload());
        recordAudit(principal, ipAddress, "AI_THREAT_ANALYSIS", prepared.projectKey(),
                Map.of("riskScore", response.riskScore(), "riskLevel", response.riskLevel()));
        return response;
    }

    public AiFixCodeResponse fixCode(
            String projectKey,
            AiFixCodeRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        PreparedAiPayload prepared = readInTx(() -> {
            ProjectEntity project = loadAuthorizedProject(projectKey, principal);
            VulnerabilityEntity vuln = request != null && request.vulnerabilityId() != null
                    ? loadProjectVulnOrThrow(request.vulnerabilityId(), project)
                    : null;
            BugReportEntity bug = request != null && request.bugId() != null
                    ? loadProjectBugOrThrow(request.bugId(), project)
                    : null;

            String code = request != null && request.code() != null && !request.code().isBlank()
                    ? request.code()
                    : (vuln != null ? vuln.getCodeSnippet() : null);
            String filePath = request != null && request.filePath() != null && !request.filePath().isBlank()
                    ? request.filePath()
                    : (vuln != null ? vuln.getFilePath() : null);
            Integer lineNumber = request != null && request.lineNumber() != null
                    ? request.lineNumber()
                    : (vuln != null ? vuln.getLineNumber() : null);

            Map<String, Object> workerPayload = new LinkedHashMap<>();
            workerPayload.put("language",
                    request != null && request.language() != null && !request.language().isBlank()
                            ? request.language().trim()
                            : "auto");
            if (code != null) {
                workerPayload.put("code", code);
            }
            if (filePath != null) {
                workerPayload.put("file_path", filePath);
            }
            if (lineNumber != null) {
                workerPayload.put("line_number", lineNumber);
            }
            if (vuln != null) {
                putIfNotNull(workerPayload, "rule_id", vuln.getRuleId());
                putIfNotNull(workerPayload, "cwe_id", vuln.getCweId());
                putIfNotNull(workerPayload, "title", vuln.getTitle());
                putIfNotNull(workerPayload, "endpoint_url", vuln.getEndpointUrl());
            } else if (bug != null) {
                putIfNotNull(workerPayload, "title", bug.getTitle());
                if (bug.getTestExecution() != null && bug.getTestExecution().getTestCase() != null) {
                    putIfNotNull(workerPayload, "rule_id", bug.getTestExecution().getTestCase().getCaseKey());
                }
            }
            return new PreparedAiPayload(project.getProjectKey(), workerPayload);
        });

        AiFixCodeResponse response = securityEngineClient.fixCode(prepared.workerPayload());
        recordAudit(principal, ipAddress, "AI_CODE_FIX", prepared.projectKey(),
                Map.of("language", response.language(), "errorLine", response.errorLineNumber()));
        return response;
    }

    public AiOptimizeCodeResponse optimizeCode(
            String projectKey,
            AiOptimizeCodeRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        PreparedAiPayload prepared = readInTx(() -> {
            ProjectEntity project = loadAuthorizedProject(projectKey, principal);
            Map<String, Object> workerPayload = new LinkedHashMap<>();
            workerPayload.put("code", request.code());
            workerPayload.put("language",
                    request.language() != null && !request.language().isBlank()
                            ? request.language().trim()
                            : "auto");
            if (request.filePath() != null && !request.filePath().isBlank()) {
                workerPayload.put("file_path", request.filePath().trim());
            }
            return new PreparedAiPayload(project.getProjectKey(), workerPayload);
        });

        AiOptimizeCodeResponse response = securityEngineClient.optimizeCode(prepared.workerPayload());
        recordAudit(principal, ipAddress, "AI_CODE_OPTIMIZE", prepared.projectKey(),
                Map.of("language", response.language(), "optimizationsCount", response.optimizationsCount()));
        return response;
    }

    public AiChatResponse chat(
            String projectKey,
            AiChatRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        PreparedAiPayload prepared = readInTx(() -> {
            ProjectEntity project = loadAuthorizedProject(projectKey, principal);
            List<VulnerabilityEntity> vulns =
                    vulnerabilityRepository.findByProjectIdOrderByDetectedAtDesc(project.getId());
            List<BugReportEntity> bugs = bugReportRepository.findByProjectIdOrderByCreatedAtDesc(project.getId());
            List<AssessmentEntity> assessments =
                    assessmentRepository.findByProjectIdOrderByCreatedAtDesc(project.getId());

            Long selectedFindingId = null;
            if (request.vulnerabilityId() != null) {
                selectedFindingId = loadProjectVulnOrThrow(request.vulnerabilityId(), project).getId();
            } else if (request.bugId() != null) {
                selectedFindingId = loadProjectBugOrThrow(request.bugId(), project).getId();
            }

            Map<String, Object> workerPayload = new LinkedHashMap<>();
            workerPayload.put("message", request.message());
            workerPayload.put("project_key", project.getProjectKey());
            String targetUrl = resolveDefaultTargetUrl(project, assessments);
            if (targetUrl != null) {
                workerPayload.put("target_url", targetUrl);
            }
            workerPayload.put("vulnerabilities", serializeVulnerabilities(vulns));
            workerPayload.put("bugs", serializeBugs(bugs));
            workerPayload.put("assessments", serializeAssessments(assessments));
            workerPayload.put("executions", serializeExecutions(project.getId()));
            List<String> discoveredEndpoints = collectDiscoveredEndpoints(vulns, targetUrl);
            if (!discoveredEndpoints.isEmpty()) {
                workerPayload.put("discovered_endpoints", discoveredEndpoints);
            }
            if (request.codeSnippet() != null && !request.codeSnippet().isBlank()) {
                workerPayload.put("code_snippet", request.codeSnippet());
            }
            if (request.language() != null && !request.language().isBlank()) {
                workerPayload.put("language", request.language().trim());
            }
            if (request.lineNumber() != null) {
                workerPayload.put("line_number", request.lineNumber());
            }
            if (selectedFindingId != null) {
                workerPayload.put("selected_finding_id", selectedFindingId);
            }
            if (request.history() != null && !request.history().isEmpty()) {
                workerPayload.put("history", request.history());
            }
            if (request.preferredProvider() != null && !request.preferredProvider().isBlank()) {
                workerPayload.put("preferred_provider", request.preferredProvider().trim());
            }
            workerPayload.put("free_only", !Boolean.FALSE.equals(request.freeOnly()));
            return new PreparedAiPayload(project.getProjectKey(), workerPayload);
        });

        AiChatResponse response = securityEngineClient.chatCopilot(prepared.workerPayload());
        recordAudit(principal, ipAddress, "AI_COPILOT_CHAT", prepared.projectKey(),
                Map.of("intent", response.intent(), "mode", response.mode()));
        return response;
    }

    public AiProvidersCatalogResponse listAiProviders(
            String projectKey,
            SentinelUserPrincipal principal) {
        readInTx(() -> loadAuthorizedProject(projectKey, principal));
        return securityEngineClient.getAiProviders();
    }

    public AiRootCauseResponse analyzeRootCause(
            String projectKey,
            AiRootCauseRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        PreparedAiPayload prepared = readInTx(() -> {
            ProjectEntity project = loadAuthorizedProject(projectKey, principal);
            List<VulnerabilityEntity> vulns =
                    vulnerabilityRepository.findByProjectIdOrderByDetectedAtDesc(project.getId());
            List<BugReportEntity> bugs = bugReportRepository.findByProjectIdOrderByCreatedAtDesc(project.getId());
            List<AssessmentEntity> assessments =
                    assessmentRepository.findByProjectIdOrderByCreatedAtDesc(project.getId());
            String targetUrl = request != null && request.targetUrl() != null && !request.targetUrl().isBlank()
                    ? request.targetUrl().trim()
                    : resolveDefaultTargetUrl(project, assessments);

            Map<String, Object> workerPayload = new LinkedHashMap<>();
            workerPayload.put("project_key", project.getProjectKey());
            if (targetUrl != null) {
                workerPayload.put("target_url", targetUrl);
            }
            workerPayload.put("vulnerabilities", serializeVulnerabilities(vulns));
            workerPayload.put("bugs", serializeBugs(bugs));
            workerPayload.put("executions", serializeExecutions(project.getId()));
            if (request != null && request.logs() != null && !request.logs().isEmpty()) {
                workerPayload.put("logs", request.logs());
            }
            return new PreparedAiPayload(project.getProjectKey(), workerPayload);
        });

        AiRootCauseResponse workerResp = securityEngineClient.analyzeRootCause(prepared.workerPayload());
        Long persistedId = writeInTx(() -> {
            if (aiRcaReportRepository == null) {
                return null;
            }
            ProjectEntity project = projectRepository.findByProjectKey(prepared.projectKey()).orElse(null);
            if (project == null) {
                return null;
            }
            UserEntity actor = userRepository.findById(principal.getUserId()).orElse(null);
            AiRcaReportEntity entity = new AiRcaReportEntity();
            entity.setProject(project);
            entity.setCreatedBy(actor);
            entity.setPrimaryCategory(nonBlank(workerResp.primaryCategory(), "CLEAN"));
            entity.setFaithfulnessScore(workerResp.faithfulnessScore() != null
                    ? BigDecimal.valueOf(workerResp.faithfulnessScore()).setScale(3, RoundingMode.HALF_UP)
                    : null);
            entity.setObservedFactsCount(workerResp.observedFactsCount());
            entity.setInferredCount(workerResp.inferredCount());
            entity.setHypothesesCount(workerResp.hypothesesCount());
            entity.setExecutiveSummary(nonBlank(workerResp.executiveSummary(), "RCA summary"));
            entity.setPayloadJson(objectMapper.convertValue(workerResp, Map.class));
            AiRcaReportEntity saved = aiRcaReportRepository.saveAndFlush(entity);
            Map<String, Object> rcaAuditDetails = new LinkedHashMap<>();
            rcaAuditDetails.put("primaryCategory", nonBlank(workerResp.primaryCategory(), "CLEAN"));
            if (workerResp.faithfulnessScore() != null) {
                rcaAuditDetails.put("faithfulnessScore", workerResp.faithfulnessScore());
            }
            auditService.record(actor, principal.getUsername(), "AI_RCA_ANALYZED", "PROJECT",
                    project.getProjectKey(), "SUCCESS", ipAddress, rcaAuditDetails);
            return saved.getId();
        });

        return new AiRootCauseResponse(
                persistedId,
                workerResp.projectKey(),
                workerResp.engine(),
                workerResp.primaryCategory(),
                workerResp.faithfulnessScore(),
                workerResp.observedFactsCount(),
                workerResp.inferredCount(),
                workerResp.hypothesesCount(),
                workerResp.correlatedSignals(),
                workerResp.hypotheses(),
                workerResp.executiveSummary(),
                workerResp.safetyNotice());
    }

    public List<AiRootCauseResponse> listRootCauseHistory(String projectKey, SentinelUserPrincipal principal) {
        return readInTx(() -> {
            ProjectEntity project = loadAuthorizedProject(projectKey, principal);
            if (aiRcaReportRepository == null) {
                return List.of();
            }
            return aiRcaReportRepository.findByProjectIdOrderByCreatedAtDesc(project.getId()).stream()
                    .limit(10)
                    .map(entity -> {
                        AiRootCauseResponse converted = objectMapper.convertValue(
                                entity.getPayloadJson(), AiRootCauseResponse.class);
                        return new AiRootCauseResponse(
                                entity.getId(),
                                converted.projectKey(),
                                converted.engine(),
                                converted.primaryCategory(),
                                converted.faithfulnessScore(),
                                converted.observedFactsCount(),
                                converted.inferredCount(),
                                converted.hypothesesCount(),
                                converted.correlatedSignals(),
                                converted.hypotheses(),
                                converted.executiveSummary(),
                                converted.safetyNotice());
                    })
                    .toList();
        });
    }

    public AiGenerateTestsResponse generateTests(
            String projectKey,
            AiGenerateTestsRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        PreparedAiPayload prepared = readInTx(() -> {
            ProjectEntity project = loadAuthorizedProject(projectKey, principal);
            List<VulnerabilityEntity> vulns =
                    vulnerabilityRepository.findByProjectIdOrderByDetectedAtDesc(project.getId());
            List<BugReportEntity> bugs = bugReportRepository.findByProjectIdOrderByCreatedAtDesc(project.getId());
            List<AssessmentEntity> assessments =
                    assessmentRepository.findByProjectIdOrderByCreatedAtDesc(project.getId());
            String targetUrl = request != null && request.targetUrl() != null && !request.targetUrl().isBlank()
                    ? request.targetUrl().trim()
                    : resolveDefaultTargetUrl(project, assessments);

            List<String> existingKeys = new ArrayList<>();
            List<String> existingTitles = new ArrayList<>();
            if (testCaseRepository != null) {
                for (TestCaseEntity tc : testCaseRepository.findByProjectIdOrderByCaseKeyAsc(project.getId())) {
                    existingKeys.add(tc.getCaseKey());
                    existingTitles.add(tc.getTitle());
                }
            }
            if (aiGeneratedTestSpecRepository != null) {
                for (AiGeneratedTestSpecEntity sp : aiGeneratedTestSpecRepository
                        .findByProjectIdOrderByCreatedAtDesc(project.getId())) {
                    existingKeys.add(sp.getSpecKey());
                    existingTitles.add(sp.getTitle());
                }
            }

            Map<String, Object> workerPayload = new LinkedHashMap<>();
            workerPayload.put("project_key", project.getProjectKey());
            if (targetUrl != null) {
                workerPayload.put("target_url", targetUrl);
            }
            workerPayload.put("vulnerabilities", serializeVulnerabilities(vulns));
            workerPayload.put("bugs", serializeBugs(bugs));
            workerPayload.put("discovered_endpoints", collectDiscoveredEndpoints(vulns, targetUrl));
            workerPayload.put("existing_test_keys", existingKeys);
            workerPayload.put("existing_test_titles", existingTitles);
            if (request != null && request.candidatePrompts() != null && !request.candidatePrompts().isEmpty()) {
                workerPayload.put("candidate_prompts", request.candidatePrompts());
            }
            if (request != null && request.maxCases() != null) {
                workerPayload.put("max_cases", request.maxCases());
            }
            return new PreparedAiPayload(project.getProjectKey(), workerPayload);
        });

        AiGenerateTestsResponse workerResp = securityEngineClient.generateTests(prepared.workerPayload());
        List<GeneratedTestSpecSummary> persistedSpecs = writeInTx(() -> {
            if (aiGeneratedTestSpecRepository == null) {
                return workerResp.testCases() == null ? List.of() : workerResp.testCases();
            }
            ProjectEntity project = projectRepository.findByProjectKey(prepared.projectKey()).orElse(null);
            if (project == null) {
                return workerResp.testCases() == null ? List.of() : workerResp.testCases();
            }
            UserEntity actor = userRepository.findById(principal.getUserId()).orElse(null);
            List<GeneratedTestSpecSummary> savedList = new ArrayList<>();
            if (workerResp.testCases() != null) {
                for (GeneratedTestSpecSummary item : workerResp.testCases()) {
                    AiGeneratedTestSpecEntity entity = aiGeneratedTestSpecRepository
                            .findByProjectIdAndDedupFingerprint(project.getId(), item.dedupFingerprint())
                            .orElseGet(() -> {
                                AiGeneratedTestSpecEntity created = new AiGeneratedTestSpecEntity();
                                created.setProject(project);
                                created.setCreatedBy(actor);
                                created.setSpecKey(item.specKey());
                                created.setSuiteType(item.suiteType());
                                created.setTitle(item.title());
                                created.setTargetUrl(item.targetUrl());
                                created.setPriority(nonBlank(item.priority(), "P1"));
                                created.setFramework(nonBlank(item.framework(), "PLAYWRIGHT_JAVA"));
                                created.setEvidenceLevel(nonBlank(item.evidenceLevel(), "OBSERVED"));
                                created.setRationale(nonBlank(item.rationale(), "Generated check"));
                                created.setCodePreview(nonBlank(item.codePreview(), "// verify"));
                                created.setDedupFingerprint(item.dedupFingerprint());
                                created.setReviewStatus("PENDING_REVIEW");
                                return aiGeneratedTestSpecRepository.saveAndFlush(created);
                            });
                    savedList.add(toGeneratedSummary(entity, item.citedRefs(), item.stepsOrAssertions()));
                }
            }
            auditService.record(actor, principal.getUsername(), "AI_TEST_SPECS_GENERATED", "PROJECT",
                    project.getProjectKey(), "SUCCESS", ipAddress,
                    Map.of("generatedCount", savedList.size(),
                            "skippedDuplicates", workerResp.skippedDuplicateCount(),
                            "skippedDestructive", workerResp.skippedDestructiveCount()));
            return List.copyOf(savedList);
        });

        return new AiGenerateTestsResponse(
                workerResp.projectKey(),
                workerResp.engine(),
                persistedSpecs.size(),
                workerResp.skippedDuplicateCount(),
                workerResp.skippedDestructiveCount(),
                persistedSpecs,
                workerResp.guardrailsApplied(),
                workerResp.safetyNotice());
    }

    public List<GeneratedTestSpecSummary> listGeneratedTests(String projectKey, SentinelUserPrincipal principal) {
        return readInTx(() -> {
            ProjectEntity project = loadAuthorizedProject(projectKey, principal);
            if (aiGeneratedTestSpecRepository == null) {
                return List.of();
            }
            return aiGeneratedTestSpecRepository.findByProjectIdOrderByCreatedAtDesc(project.getId()).stream()
                    .limit(30)
                    .map(entity -> toGeneratedSummary(entity, List.of(), List.of()))
                    .toList();
        });
    }

    public GeneratedTestSpecSummary reviewGeneratedTest(
            String projectKey,
            Long specId,
            ReviewGeneratedTestRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        return writeInTx(() -> {
            ProjectEntity project = loadAuthorizedProject(projectKey, principal);
            tenantAccessService.requireProjectWrite(project, principal);
            if (aiGeneratedTestSpecRepository == null) {
                throw new ResourceNotFoundException("Generated test repository unavailable");
            }
            AiGeneratedTestSpecEntity spec = aiGeneratedTestSpecRepository
                    .findByIdAndProjectId(specId, project.getId())
                    .orElseThrow(() -> new ResourceNotFoundException(
                            "Generated test spec " + specId + " not found in project " + project.getProjectKey()));
            String decision = request.decision().trim().toUpperCase(Locale.ROOT);
            if (!"APPROVED".equals(decision) && !"REJECTED".equals(decision)) {
                throw new IllegalArgumentException("Review decision must be APPROVED or REJECTED");
            }
            UserEntity actor = userRepository.findById(principal.getUserId()).orElse(null);
            spec.setReviewStatus(decision);
            spec.setReviewedBy(actor);
            spec.setReviewedAt(Instant.now());
            AiGeneratedTestSpecEntity saved = aiGeneratedTestSpecRepository.saveAndFlush(spec);

            if ("APPROVED".equals(decision) && testCaseRepository != null) {
                String uniqueCaseKey = saved.getSpecKey() + "-" + saved.getId();
                testCaseRepository.findByProjectIdAndCaseKey(project.getId(), uniqueCaseKey)
                        .orElseGet(() -> {
                            TestCaseEntity tc = new TestCaseEntity();
                            tc.setProject(project);
                            tc.setCaseKey(uniqueCaseKey);
                            tc.setTitle(saved.getTitle());
                            tc.setSuiteType(saved.getSuiteType());
                            tc.setPriority(saved.getPriority());
                            tc.setAutomated(true);
                            tc.setActive(true);
                            return testCaseRepository.saveAndFlush(tc);
                        });
            }

            auditService.record(actor, principal.getUsername(), "AI_TEST_SPEC_REVIEWED", "PROJECT",
                    project.getProjectKey(), "SUCCESS", ipAddress,
                    Map.of("specId", specId, "decision", decision));
            return toGeneratedSummary(saved, List.of(), List.of());
        });
    }

    private <T> T readInTx(Supplier<T> supplier) {
        if (readOnlyTxTemplate == null) {
            return supplier.get();
        }
        return Objects.requireNonNull(readOnlyTxTemplate.execute(status -> supplier.get()));
    }

    private <T> T writeInTx(Supplier<T> supplier) {
        if (writeTxTemplate == null) {
            return supplier.get();
        }
        return Objects.requireNonNull(writeTxTemplate.execute(status -> supplier.get()));
    }

    private ProjectEntity loadAuthorizedProject(String projectKey, SentinelUserPrincipal principal) {
        String key = projectKey.trim().toUpperCase(Locale.ROOT);
        ProjectEntity project = projectRepository.findByProjectKey(key)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found: " + key));
        tenantAccessService.requireProjectRead(project, principal);
        return project;
    }

    private VulnerabilityEntity loadProjectVulnOrThrow(Long id, ProjectEntity project) {
        return vulnerabilityRepository.findByIdAndProjectId(id, project.getId())
                .orElseThrow(() -> new ResourceNotFoundException(
                        "Vulnerability " + id + " not found in project " + project.getProjectKey()));
    }

    private BugReportEntity loadProjectBugOrThrow(Long id, ProjectEntity project) {
        return bugReportRepository.findByIdAndProjectId(id, project.getId())
                .orElseThrow(() -> new ResourceNotFoundException(
                        "Bug " + id + " not found in project " + project.getProjectKey()));
    }

    private String resolveDefaultTargetUrl(ProjectEntity project, List<AssessmentEntity> assessments) {
        if (!assessments.isEmpty() && assessments.getFirst().getAsset() != null) {
            return assessments.getFirst().getAsset().getBaseUrlOrHost();
        }
        List<AssetEntity> assets = assetRepository.findByProjectId(project.getId());
        return assets.isEmpty() ? null : assets.getFirst().getBaseUrlOrHost();
    }

    private List<Map<String, Object>> serializeVulnerabilities(List<VulnerabilityEntity> vulns) {
        return vulns.stream().limit(25).map(v -> {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", v.getId());
            putIfNotNull(item, "rule_id", v.getRuleId());
            putIfNotNull(item, "title", v.getTitle());
            putIfNotNull(item, "description", v.getDescription());
            putIfNotNull(item, "severity", v.getSeverity());
            item.put("cvss_score", v.getCvssScore());
            putIfNotNull(item, "status", v.getStatus());
            putIfNotNull(item, "cwe_id", v.getCweId());
            putIfNotNull(item, "owasp_category", v.getOwaspCategory());
            putIfNotNull(item, "file_path", v.getFilePath());
            putIfNotNull(item, "line_number", v.getLineNumber());
            putIfNotNull(item, "code_snippet", v.getCodeSnippet());
            putIfNotNull(item, "endpoint_url", v.getEndpointUrl());
            putIfNotNull(item, "http_method", v.getHttpMethod());
            putIfNotNull(item, "remediation", v.getRemediation());
            putIfNotNull(item, "reachability_status", v.getReachabilityStatus());
            putIfNotNull(item, "epss_score", v.getEpssScore());
            item.put("in_cisa_kev", v.isInCisaKev());
            putIfNotNull(item, "aspm_risk_score", v.getAspmRiskScore());
            putIfNotNull(item, "aspm_priority_tier", v.getAspmPriorityTier());
            return item;
        }).toList();
    }

    private List<Map<String, Object>> serializeExecutions(Long projectId) {
        if (testExecutionRepository == null) {
            return List.of();
        }
        return testExecutionRepository.findByAssetProjectIdOrderByExecutedAtDesc(projectId).stream()
                .limit(20)
                .map(exec -> {
                    Map<String, Object> item = new LinkedHashMap<>();
                    putIfNotNull(item, "case_key",
                            exec.getTestCase() != null ? exec.getTestCase().getCaseKey() : null);
                    putIfNotNull(item, "status", exec.getStatus());
                    putIfNotNull(item, "failure_reason", exec.getFailureReason());
                    putIfNotNull(item, "failure_category", exec.getFailureCategory());
                    item.put("healed_locator_count", exec.getHealedLocatorCount());
                    putIfNotNull(item, "healing_summary", exec.getHealingSummary());
                    putIfNotNull(item, "dom_digest", exec.getDomDigest());
                    return item;
                })
                .toList();
    }

    private static List<String> collectDiscoveredEndpoints(
            List<VulnerabilityEntity> vulns, String defaultTargetUrl) {
        List<String> endpoints = new ArrayList<>();
        for (VulnerabilityEntity v : vulns) {
            if (v.getEndpointUrl() != null && !v.getEndpointUrl().isBlank()
                    && !endpoints.contains(v.getEndpointUrl())) {
                endpoints.add(v.getEndpointUrl());
            }
        }
        if (defaultTargetUrl != null && !defaultTargetUrl.isBlank()
                && !endpoints.contains(defaultTargetUrl)) {
            endpoints.add(defaultTargetUrl);
        }
        return endpoints.stream().limit(8).toList();
    }

    private static GeneratedTestSpecSummary toGeneratedSummary(
            AiGeneratedTestSpecEntity entity,
            List<String> citedRefs,
            List<String> steps) {
        return new GeneratedTestSpecSummary(
                entity.getId(),
                entity.getSpecKey(),
                entity.getSuiteType(),
                entity.getTitle(),
                entity.getTargetUrl(),
                entity.getPriority(),
                entity.getFramework(),
                entity.getRationale(),
                entity.getEvidenceLevel(),
                citedRefs == null ? List.of() : citedRefs,
                steps == null ? List.of() : steps,
                entity.getCodePreview(),
                entity.getDedupFingerprint(),
                "PENDING_REVIEW".equals(entity.getReviewStatus()),
                entity.getReviewStatus());
    }

    private static String nonBlank(String value, String fallback) {
        return value != null && !value.isBlank() ? value : fallback;
    }

    private record PreparedAiPayload(String projectKey, Map<String, Object> workerPayload) {
    }

    private List<Map<String, Object>> serializeBugs(List<BugReportEntity> bugs) {
        return bugs.stream().limit(20).map(b -> {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", b.getId());
            putIfNotNull(item, "bug_key", b.getBugKey());
            putIfNotNull(item, "title", b.getTitle());
            putIfNotNull(item, "description", b.getDescription());
            putIfNotNull(item, "severity", b.getSeverity());
            putIfNotNull(item, "status", b.getStatus());
            return item;
        }).toList();
    }

    private List<Map<String, Object>> serializeAssessments(List<AssessmentEntity> assessments) {
        return assessments.stream().limit(10).map(a -> {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("assessment_key", a.getAssessmentKey());
            item.put("mode", a.getMode());
            item.put("status", a.getStatus());
            return item;
        }).toList();
    }

    private void recordAudit(
            SentinelUserPrincipal principal,
            String ipAddress,
            String action,
            String resourceId,
            Map<String, Object> details) {
        UserEntity actor = userRepository.findById(principal.getUserId()).orElse(null);
        auditService.record(actor, principal.getUsername(), action, "PROJECT", resourceId,
                "SUCCESS", ipAddress, details);
    }

    private static void putIfNotNull(Map<String, Object> target, String key, Object val) {
        if (val != null) {
            target.put(key, val);
        }
    }
}
