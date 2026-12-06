package com.sentinelx.orchestration;

import com.sentinelx.authentication.AuditService;
import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.authentication.TenantAccessService;
import com.sentinelx.common.ResourceNotFoundException;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiChatRequest;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiChatResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiFixCodeRequest;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiFixCodeResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiOptimizeCodeRequest;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiOptimizeCodeResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiThreatResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.ThreatAnalyzeRequest;
import com.sentinelx.persistence.entity.AssessmentEntity;
import com.sentinelx.persistence.entity.AssetEntity;
import com.sentinelx.persistence.entity.BugReportEntity;
import com.sentinelx.persistence.entity.ProjectEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.entity.VulnerabilityEntity;
import com.sentinelx.persistence.repository.AssessmentRepository;
import com.sentinelx.persistence.repository.AssetRepository;
import com.sentinelx.persistence.repository.BugReportRepository;
import com.sentinelx.persistence.repository.ProjectRepository;
import com.sentinelx.persistence.repository.UserRepository;
import com.sentinelx.persistence.repository.VulnerabilityRepository;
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
    private final UserRepository userRepository;
    private final TenantAccessService tenantAccessService;
    private final AuditService auditService;
    private final SecurityEngineClient securityEngineClient;
    private final TransactionTemplate readOnlyTxTemplate;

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
                bugReportRepository, userRepository, tenantAccessService, auditService,
                securityEngineClient, null);
    }

    @Autowired
    public AiAssistantService(
            ProjectRepository projectRepository,
            AssetRepository assetRepository,
            AssessmentRepository assessmentRepository,
            VulnerabilityRepository vulnerabilityRepository,
            BugReportRepository bugReportRepository,
            UserRepository userRepository,
            TenantAccessService tenantAccessService,
            AuditService auditService,
            SecurityEngineClient securityEngineClient,
            PlatformTransactionManager transactionManager) {
        this.projectRepository = projectRepository;
        this.assetRepository = assetRepository;
        this.assessmentRepository = assessmentRepository;
        this.vulnerabilityRepository = vulnerabilityRepository;
        this.bugReportRepository = bugReportRepository;
        this.userRepository = userRepository;
        this.tenantAccessService = tenantAccessService;
        this.auditService = auditService;
        this.securityEngineClient = securityEngineClient;
        if (transactionManager != null) {
            TransactionTemplate tmpl = new TransactionTemplate(transactionManager);
            tmpl.setReadOnly(true);
            tmpl.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRED);
            this.readOnlyTxTemplate = tmpl;
        } else {
            this.readOnlyTxTemplate = null;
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
            return new PreparedAiPayload(project.getProjectKey(), workerPayload);
        });

        AiChatResponse response = securityEngineClient.chatCopilot(prepared.workerPayload());
        recordAudit(principal, ipAddress, "AI_COPILOT_CHAT", prepared.projectKey(),
                Map.of("intent", response.intent(), "mode", response.mode()));
        return response;
    }

    private <T> T readInTx(Supplier<T> supplier) {
        if (readOnlyTxTemplate == null) {
            return supplier.get();
        }
        return Objects.requireNonNull(readOnlyTxTemplate.execute(status -> supplier.get()));
    }

    private record PreparedAiPayload(String projectKey, Map<String, Object> workerPayload) {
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
            return item;
        }).toList();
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
