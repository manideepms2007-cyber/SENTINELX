package com.sentinelx.orchestration;

import com.sentinelx.authentication.AuditService;
import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.authentication.TenantAccessService;
import com.sentinelx.common.ResourceNotFoundException;
import com.sentinelx.common.ScopeViolationException;
import com.sentinelx.orchestration.QaProbeExecutor.CollectedArtifact;
import com.sentinelx.orchestration.QaProbeExecutor.DetectedDefect;
import com.sentinelx.orchestration.QaProbeExecutor.ExecutedCheck;
import com.sentinelx.orchestration.QaProbeExecutor.ProbeBatchOutcome;
import com.sentinelx.orchestration.dto.ExecutionJobDtos.JourneyStepPayload;
import com.sentinelx.orchestration.dto.ExecutionJobDtos.QaEvidenceArtifactSummary;
import com.sentinelx.orchestration.dto.QaDtos.BugReportSummary;
import com.sentinelx.orchestration.dto.QaDtos.ExecuteQaRequest;
import com.sentinelx.orchestration.dto.QaDtos.QaAssessmentResultResponse;
import com.sentinelx.orchestration.dto.QaDtos.TestExecutionSummary;
import com.sentinelx.orchestration.dto.QaDtos.UpdateBugStatusRequest;
import com.sentinelx.persistence.entity.AssessmentEntity;
import com.sentinelx.persistence.entity.AssetEntity;
import com.sentinelx.persistence.entity.BugReportEntity;
import com.sentinelx.persistence.entity.ExecutionJobEntity;
import com.sentinelx.persistence.entity.ProjectEntity;
import com.sentinelx.persistence.entity.TestCaseEntity;
import com.sentinelx.persistence.entity.TestExecutionEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.redis.RedisStateService;
import com.sentinelx.persistence.repository.AssessmentRepository;
import com.sentinelx.persistence.repository.BugReportRepository;
import com.sentinelx.persistence.repository.ExecutionJobRepository;
import com.sentinelx.persistence.repository.ProjectRepository;
import com.sentinelx.persistence.repository.TestCaseRepository;
import com.sentinelx.persistence.repository.TestExecutionRepository;
import com.sentinelx.persistence.repository.UserRepository;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Executes scoped automated QA assessments, persists test executions and defects, and serves screenshots.
 */
@Service
public class QaAutomationService {

    private static final Pattern SAFE_PNG_NAME = Pattern.compile("^[A-Za-z0-9._-]+\\.png$");
    private static final Pattern SAFE_ZIP_NAME = Pattern.compile("^[A-Za-z0-9._-]+\\.zip$");

    private final AssessmentRepository assessmentRepository;
    private final ProjectRepository projectRepository;
    private final TestCaseRepository testCaseRepository;
    private final TestExecutionRepository testExecutionRepository;
    private final BugReportRepository bugReportRepository;
    private final UserRepository userRepository;
    private final TenantAccessService tenantAccessService;
    private final TargetScopeService targetScopeService;
    private final RedisStateService redisStateService;
    private final AuditService auditService;
    private final QaProbeExecutor probeExecutor;
    private final TransactionTemplate transactionTemplate;
    private final EvidenceCollectorService evidenceCollectorService;
    private final ExecutionManagerService executionManagerService;
    private final ExecutionJobRepository executionJobRepository;

    public QaAutomationService(
            AssessmentRepository assessmentRepository,
            ProjectRepository projectRepository,
            TestCaseRepository testCaseRepository,
            TestExecutionRepository testExecutionRepository,
            BugReportRepository bugReportRepository,
            UserRepository userRepository,
            TenantAccessService tenantAccessService,
            TargetScopeService targetScopeService,
            RedisStateService redisStateService,
            AuditService auditService,
            QaProbeExecutor probeExecutor,
            TransactionTemplate transactionTemplate) {
        this(assessmentRepository, projectRepository, testCaseRepository, testExecutionRepository,
                bugReportRepository, userRepository, tenantAccessService, targetScopeService,
                redisStateService, auditService, probeExecutor, transactionTemplate,
                null, null, null);
    }

    @Autowired
    public QaAutomationService(
            AssessmentRepository assessmentRepository,
            ProjectRepository projectRepository,
            TestCaseRepository testCaseRepository,
            TestExecutionRepository testExecutionRepository,
            BugReportRepository bugReportRepository,
            UserRepository userRepository,
            TenantAccessService tenantAccessService,
            TargetScopeService targetScopeService,
            RedisStateService redisStateService,
            AuditService auditService,
            QaProbeExecutor probeExecutor,
            TransactionTemplate transactionTemplate,
            EvidenceCollectorService evidenceCollectorService,
            ExecutionManagerService executionManagerService,
            ExecutionJobRepository executionJobRepository) {
        this.assessmentRepository = assessmentRepository;
        this.projectRepository = projectRepository;
        this.testCaseRepository = testCaseRepository;
        this.testExecutionRepository = testExecutionRepository;
        this.bugReportRepository = bugReportRepository;
        this.userRepository = userRepository;
        this.tenantAccessService = tenantAccessService;
        this.targetScopeService = targetScopeService;
        this.redisStateService = redisStateService;
        this.auditService = auditService;
        this.probeExecutor = probeExecutor;
        this.transactionTemplate = transactionTemplate;
        this.evidenceCollectorService = evidenceCollectorService;
        this.executionManagerService = executionManagerService;
        this.executionJobRepository = executionJobRepository;
    }

    /**
     * Validates scope, runs QA probes outside any long PostgreSQL transaction, and persists results cleanly.
     */
    public QaAssessmentResultResponse executeQaAssessment(
            String assessmentKey,
            ExecuteQaRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        AssessmentSnapshot snapshot = Objects.requireNonNull(transactionTemplate.execute(status -> {
            AssessmentEntity assessment = findAssessmentOrThrow(assessmentKey);
            ProjectEntity project = assessment.getProject();
            tenantAccessService.requireProjectAssess(project, principal);
            AssetEntity asset = assessment.getAsset();
            UserEntity actor = userRepository.findById(principal.getUserId())
                    .orElseThrow(() -> new ResourceNotFoundException("User not found"));

            if (!asset.isAuthorized() || asset.getAuthorizationRef() == null
                    || asset.getAuthorizationRef().isBlank()) {
                auditService.recordGuaranteed(
                        actor, actor.getUsername(), "QA_EXECUTION_BLOCKED", "ASSESSMENT",
                        assessment.getAssessmentKey(), "DENIED", ipAddress,
                        Map.of("reason", "ASSET_NOT_AUTHORIZED"));
                throw new ScopeViolationException(
                        "Target asset '" + asset.getName() + "' is not authorized for QA execution");
            }
            if ("BLACK_BOX".equals(assessment.getMode()) || "FULL".equals(assessment.getMode())) {
                targetScopeService.assertAuthorized(
                        asset.getBaseUrlOrHost(), project.getProjectKey(), principal, ipAddress);
            }

            assessment.setStatus("RUNNING");
            if (assessment.getStartedAt() == null) {
                assessment.setStartedAt(Instant.now());
            }
            assessmentRepository.saveAndFlush(assessment);

            Map<String, String> parentStatuses = new LinkedHashMap<>();
            String parentKey = null;
            if (assessment.getParentAssessment() != null) {
                parentKey = assessment.getParentAssessment().getAssessmentKey();
                for (TestExecutionEntity prev : testExecutionRepository.findByAssessmentIdOrderByExecutedAtDesc(
                        assessment.getParentAssessment().getId())) {
                    if (prev.getTestCase() != null) {
                        parentStatuses.putIfAbsent(prev.getTestCase().getCaseKey(), prev.getStatus());
                    }
                }
            }

            String trackedJobKey = null;
            if (executionManagerService != null) {
                trackedJobKey = executionManagerService.startInlineJob(
                        assessment,
                        request != null && request.uiEngine() != null
                                ? "QA_" + request.uiEngine().trim().toUpperCase(Locale.ROOT)
                                : "QA_FULL_SUITE",
                        Map.of("p95BudgetMs", request != null && request.p95BudgetMs() != null
                                ? request.p95BudgetMs()
                                : 2000L),
                        actor.getUsername());
            }

            return new AssessmentSnapshot(
                    assessment.getId(),
                    assessment.getAssessmentKey(),
                    project.getProjectKey(),
                    asset.getBaseUrlOrHost(),
                    assessment.getMode(),
                    Set.copyOf(assessment.getCategoriesJson()),
                    parentKey,
                    Map.copyOf(parentStatuses),
                    trackedJobKey);
        }));

        redisStateService.setAssessmentState(
                snapshot.assessmentKey(),
                "RUNNING",
                snapshot.mode(),
                snapshot.categories().size(),
                snapshot.projectKey());

        long p95BudgetMs = (request != null && request.p95BudgetMs() != null) ? request.p95BudgetMs() : 2_000L;
        boolean captureShot = request == null || !Boolean.FALSE.equals(request.captureScreenshot());
        boolean needsUiBrowser = snapshot.categories().stream().anyMatch(cat -> Set.of(
                "FUNCTIONAL_QA",
                "UI_TESTING",
                "ACCESSIBILITY_TESTING",
                "COMPATIBILITY_TESTING").contains(cat));
        boolean enableBrowserCapture = (request != null && request.enableBrowserCapture() != null)
                ? Boolean.TRUE.equals(request.enableBrowserCapture())
                : needsUiBrowser;
        boolean captureTrace = (request != null && request.captureTrace() != null)
                ? request.captureTrace()
                : (enableBrowserCapture && captureShot);
        boolean multiStep = request != null && Boolean.TRUE.equals(request.executeMultiStepJourney());
        String uiEngine = request != null && request.uiEngine() != null
                ? request.uiEngine()
                : "PLAYWRIGHT";
        String openApiSpecUrl = request != null ? request.openApiSpecUrl() : null;
        boolean runApiMutations = request != null && Boolean.TRUE.equals(request.runApiMutations());
        List<JourneyStepPayload> journeySteps = request != null && request.journeySteps() != null
                ? request.journeySteps()
                : List.of();

        ProbeBatchOutcome outcome;
        try {
            outcome = probeExecutor.executeProbes(
                    snapshot.assessmentKey(),
                    snapshot.mode(),
                    snapshot.targetUrl(),
                    snapshot.categories(),
                    p95BudgetMs,
                    captureShot,
                    enableBrowserCapture,
                    snapshot.parentAssessmentKey(),
                    captureTrace,
                    multiStep,
                    snapshot.parentCheckStatuses(),
                    uiEngine,
                    journeySteps,
                    openApiSpecUrl,
                    runApiMutations);
        } catch (Exception ex) {
            recordQaFailure(snapshot, principal, ipAddress, ex.getMessage());
            if (executionManagerService != null) {
                executionManagerService.completeInlineJob(snapshot.trackedJobKey(), true, ex.getMessage(), Map.of());
            }
            if (ex instanceof RuntimeException runtimeEx) {
                throw runtimeEx;
            }
            throw new IllegalStateException("QA execution failed: " + ex.getMessage(), ex);
        }

        QaAssessmentResultResponse persisted = Objects.requireNonNull(transactionTemplate.execute(status -> {
            AssessmentEntity assessment = findAssessmentOrThrow(snapshot.assessmentKey());
            ProjectEntity project = assessment.getProject();
            AssetEntity asset = assessment.getAsset();
            UserEntity actor = userRepository.findById(principal.getUserId())
                    .orElseThrow(() -> new ResourceNotFoundException("User not found"));

            String batchId = "QA-" + snapshot.assessmentKey() + "-"
                    + UUID.randomUUID().toString().substring(0, 6).toUpperCase(Locale.ROOT);
            Map<String, TestExecutionEntity> executionsByCase = new LinkedHashMap<>();

            for (ExecutedCheck check : outcome.checks()) {
                TestCaseEntity testCase = testCaseRepository.findByProjectIdAndCaseKey(project.getId(), check.caseKey())
                        .orElseGet(() -> {
                            TestCaseEntity tc = new TestCaseEntity();
                            tc.setProject(project);
                            tc.setCaseKey(check.caseKey());
                            tc.setTitle(check.title());
                            tc.setSuiteType(check.suiteType());
                            tc.setPriority(check.priority());
                            tc.setAutomated(true);
                            tc.setActive(true);
                            return testCaseRepository.saveAndFlush(tc);
                        });

                TestExecutionEntity exec = new TestExecutionEntity();
                exec.setTestCase(testCase);
                exec.setAsset(asset);
                exec.setAssessment(assessment);
                exec.setExecutionBatchId(batchId);
                exec.setStatus(check.status());
                exec.setDurationMs(check.durationMs());
                exec.setBrowserOrClient(check.browserOrClient());
                exec.setFailureReason(check.failureReason());
                exec.setScreenshotPath(check.screenshotFileName());
                exec.setTracePath(check.traceFileName());
                exec.setFailureCategory(check.failureCategory());
                exec.setHealedLocatorCount(check.healedLocatorCount());
                exec.setHealingSummary(check.healingSummary());
                exec.setDomDigest(check.domDigest());
                exec.setExecutedBy(actor);
                executionsByCase.put(check.caseKey(), testExecutionRepository.saveAndFlush(exec));
            }

            Map<String, BugReportEntity> activeBugsByKey = new LinkedHashMap<>();
            for (BugReportEntity existing : bugReportRepository.findByProjectIdOrderByCreatedAtDesc(project.getId())) {
                if (!"OPEN".equals(existing.getStatus()) && !"IN_PROGRESS".equals(existing.getStatus())) {
                    continue;
                }
                String existingCaseKey = existing.getTestExecution() != null
                        && existing.getTestExecution().getTestCase() != null
                        ? existing.getTestExecution().getTestCase().getCaseKey()
                        : "";
                activeBugsByKey.putIfAbsent(existingCaseKey + "\n" + existing.getTitle(), existing);
            }

            for (DetectedDefect defect : outcome.defects()) {
                String normalizedTitle = truncate(defect.title(), 195);
                String dedupeKey = (defect.caseKey() == null ? "" : defect.caseKey()) + "\n" + normalizedTitle;
                BugReportEntity bug = activeBugsByKey.get(dedupeKey);
                if (bug == null) {
                    bug = new BugReportEntity();
                    bug.setProject(project);
                    bug.setBugKey("BUG-" + UUID.randomUUID().toString()
                            .replace("-", "")
                            .substring(0, 8)
                            .toUpperCase(Locale.ROOT));
                    bug.setStatus("OPEN");
                }
                bug.setTestExecution(executionsByCase.get(defect.caseKey()));
                bug.setTitle(normalizedTitle);
                bug.setDescription(defect.description());
                bug.setSeverity(defect.severity());
                bug.setReportedBy(actor);
                activeBugsByKey.put(dedupeKey, bugReportRepository.saveAndFlush(bug));
            }

            ExecutionJobEntity trackedJob = snapshot.trackedJobKey() != null && executionJobRepository != null
                    ? executionJobRepository.findByJobKey(snapshot.trackedJobKey()).orElse(null)
                    : null;
            if (evidenceCollectorService != null && outcome.artifacts() != null) {
                TestExecutionEntity primaryExec = executionsByCase.values().stream().findFirst().orElse(null);
                for (CollectedArtifact art : outcome.artifacts()) {
                    if (art.inlineContent() != null) {
                        evidenceCollectorService.recordInlineArtifact(
                                assessment, trackedJob, primaryExec, art.artifactType(),
                                art.fileName(), art.contentType(), art.inlineContent());
                    } else {
                        evidenceCollectorService.recordLocalFileArtifact(
                                assessment, trackedJob, primaryExec, art.artifactType(),
                                art.fileName(), art.contentType(), art.localPath());
                    }
                }
            }

            Map<String, Object> summary = new LinkedHashMap<>(assessment.getSummaryJson());
            summary.put("qaPassed", outcome.passedCount());
            summary.put("qaFailed", outcome.failedCount());
            summary.put("qaSkipped", outcome.skippedCount());
            summary.put("qaDurationMs", outcome.totalDurationMs());
            summary.put("p95LatencyMs", outcome.p95LatencyMs());
            if (outcome.accessibilityScore() != null) {
                summary.put("accessibilityScore", outcome.accessibilityScore());
            } else {
                summary.remove("accessibilityScore");
            }
            summary.put("bugsLogged", outcome.defects().size());
            summary.put("executionBatchId", batchId);
            if (snapshot.trackedJobKey() != null) {
                summary.put("latestJobKey", snapshot.trackedJobKey());
            }
            summary.put("executedAt", Instant.now().toString());

            assessment.setSummaryJson(summary);
            assessment.setStatus("COMPLETED");
            assessment.setCompletedAt(Instant.now());
            AssessmentEntity savedAssessment = assessmentRepository.saveAndFlush(assessment);

            if (executionManagerService != null && snapshot.trackedJobKey() != null) {
                Map<String, Object> jobSummary = new LinkedHashMap<>();
                jobSummary.put("passedCount", outcome.passedCount());
                jobSummary.put("failedCount", outcome.failedCount());
                jobSummary.put("skippedCount", outcome.skippedCount());
                jobSummary.put("durationMs", outcome.totalDurationMs());
                jobSummary.put("p95LatencyMs", outcome.p95LatencyMs());
                if (outcome.accessibilityScore() != null) {
                    jobSummary.put("accessibilityScore", outcome.accessibilityScore());
                }
                executionManagerService.completeInlineJob(
                        snapshot.trackedJobKey(),
                        false,
                        null,
                        jobSummary);
            }

            auditService.record(
                    actor,
                    actor.getUsername(),
                    "ASSESSMENT_QA_EXECUTED",
                    "ASSESSMENT",
                    savedAssessment.getAssessmentKey(),
                    "SUCCESS",
                    ipAddress,
                    Map.of(
                            "projectKey", project.getProjectKey(),
                            "batchId", batchId,
                            "passed", outcome.passedCount(),
                            "failed", outcome.failedCount(),
                            "bugsLogged", outcome.defects().size()));

            return buildResultResponse(savedAssessment);
        }));

        redisStateService.setAssessmentState(
                snapshot.assessmentKey(),
                "COMPLETED",
                snapshot.mode(),
                snapshot.categories().size(),
                snapshot.projectKey());

        return persisted;
    }

    @Transactional(readOnly = true)
    public QaAssessmentResultResponse getQaResults(String assessmentKey, SentinelUserPrincipal principal) {
        AssessmentEntity assessment = findAssessmentOrThrow(assessmentKey);
        tenantAccessService.requireProjectRead(assessment.getProject(), principal);
        return buildResultResponse(assessment);
    }

    @Transactional(readOnly = true)
    public List<BugReportSummary> listProjectBugs(String projectKey, SentinelUserPrincipal principal) {
        ProjectEntity project = findProjectOrThrow(projectKey);
        tenantAccessService.requireProjectRead(project, principal);
        return bugReportRepository.findByProjectIdOrderByCreatedAtDesc(project.getId()).stream()
                .map(QaAutomationService::toBugSummary)
                .toList();
    }

    @Transactional
    public BugReportSummary updateBugStatus(
            String projectKey,
            Long bugId,
            UpdateBugStatusRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        ProjectEntity project = findProjectOrThrow(projectKey);
        tenantAccessService.requireProjectWrite(project, principal);
        BugReportEntity bug = bugReportRepository.findByIdAndProjectId(bugId, project.getId())
                .orElseThrow(() -> new ResourceNotFoundException(
                        "Bug " + bugId + " not found in project " + project.getProjectKey()));
        String nextStatus = request.status().trim().toUpperCase(Locale.ROOT);
        bug.setStatus(nextStatus);
        BugReportEntity saved = bugReportRepository.saveAndFlush(bug);

        UserEntity actor = userRepository.findById(principal.getUserId()).orElse(null);
        auditService.record(
                actor,
                principal.getUsername(),
                "BUG_STATUS_UPDATED",
                "BUG_REPORT",
                saved.getBugKey(),
                "SUCCESS",
                ipAddress,
                Map.of("projectKey", project.getProjectKey(), "status", nextStatus));
        return toBugSummary(saved);
    }

    @Transactional(readOnly = true)
    public byte[] loadScreenshotBytes(
            String assessmentKey,
            String fileName,
            SentinelUserPrincipal principal) {
        return loadAssessmentArtifactBytes(assessmentKey, fileName, SAFE_PNG_NAME, "Screenshot", principal);
    }

    @Transactional(readOnly = true)
    public byte[] loadTraceBytes(
            String assessmentKey,
            String fileName,
            SentinelUserPrincipal principal) {
        return loadAssessmentArtifactBytes(assessmentKey, fileName, SAFE_ZIP_NAME, "Playwright trace", principal);
    }

    private byte[] loadAssessmentArtifactBytes(
            String assessmentKey,
            String fileName,
            Pattern allowedPattern,
            String artifactLabel,
            SentinelUserPrincipal principal) {
        AssessmentEntity assessment = findAssessmentOrThrow(assessmentKey);
        tenantAccessService.requireProjectRead(assessment.getProject(), principal);
        if (fileName == null || !allowedPattern.matcher(fileName).matches()) {
            throw new IllegalArgumentException("Invalid " + artifactLabel + " filename");
        }
        Path root = probeExecutor.getScreenshotRootDir();
        Path filePath = root.resolve(assessment.getAssessmentKey()).resolve(fileName).normalize();
        if (!filePath.startsWith(root) || !Files.isRegularFile(filePath)) {
            throw new ResourceNotFoundException(artifactLabel + " not found: " + fileName);
        }
        try {
            return Files.readAllBytes(filePath);
        } catch (IOException ex) {
            throw new ResourceNotFoundException("Unable to read " + artifactLabel + ": " + fileName);
        }
    }

    private QaAssessmentResultResponse buildResultResponse(AssessmentEntity assessment) {
        List<TestExecutionEntity> execEntities =
                testExecutionRepository.findByAssessmentIdOrderByExecutedAtDesc(assessment.getId());
        Set<Long> execIds = new LinkedHashSet<>();
        List<TestExecutionSummary> executions = execEntities.stream()
                .peek(e -> execIds.add(e.getId()))
                .map(exec -> toExecutionSummary(exec, assessment.getAssessmentKey()))
                .toList();

        List<BugReportSummary> bugs = bugReportRepository.findByProjectIdOrderByCreatedAtDesc(assessment.getProject().getId())
                .stream()
                .filter(b -> b.getTestExecution() != null && execIds.contains(b.getTestExecution().getId()))
                .map(QaAutomationService::toBugSummary)
                .toList();

        int passed = (int) execEntities.stream().filter(e -> "PASSED".equals(e.getStatus())).count();
        int failed = (int) execEntities.stream()
                .filter(e -> "FAILED".equals(e.getStatus()) || "ERROR".equals(e.getStatus())).count();
        int skipped = (int) execEntities.stream().filter(e -> "SKIPPED".equals(e.getStatus())).count();

        Map<String, Object> summary = assessment.getSummaryJson();
        long totalDuration = numberOrZero(summary.get("qaDurationMs"));
        long p95Ms = numberOrZero(summary.get("p95LatencyMs"));
        Integer a11yScore = summary.get("accessibilityScore") instanceof Number n
                ? Integer.valueOf(n.intValue())
                : null;

        List<QaEvidenceArtifactSummary> artifacts = evidenceCollectorService == null
                ? List.of()
                : evidenceCollectorService.listArtifactsForAssessment(assessment);
        String latestJobKey = summary.get("latestJobKey") instanceof String s ? s : null;

        return new QaAssessmentResultResponse(
                AssessmentService.toSummary(assessment),
                passed,
                failed,
                skipped,
                totalDuration,
                p95Ms,
                a11yScore,
                executions,
                bugs,
                artifacts,
                latestJobKey);
    }

    private ProjectEntity findProjectOrThrow(String projectKey) {
        String key = projectKey.trim().toUpperCase(Locale.ROOT);
        return projectRepository.findByProjectKey(key)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found: " + key));
    }

    private AssessmentEntity findAssessmentOrThrow(String assessmentKey) {
        String key = assessmentKey.trim().toUpperCase(Locale.ROOT);
        return assessmentRepository.findByAssessmentKey(key)
                .orElseThrow(() -> new ResourceNotFoundException("Assessment not found: " + key));
    }

    private static TestExecutionSummary toExecutionSummary(TestExecutionEntity entity, String assessmentKey) {
        String shotName = entity.getScreenshotPath();
        String shotUrl = (shotName != null && !shotName.isBlank())
                ? "/api/v1/assessments/" + assessmentKey + "/screenshots/" + shotName
                : null;
        String traceName = entity.getTracePath();
        String traceUrl = (traceName != null && !traceName.isBlank())
                ? "/api/v1/assessments/" + assessmentKey + "/traces/" + traceName
                : null;
        return new TestExecutionSummary(
                entity.getId(),
                entity.getTestCase().getCaseKey(),
                entity.getTestCase().getTitle(),
                entity.getTestCase().getSuiteType(),
                entity.getTestCase().getPriority(),
                entity.getExecutionBatchId(),
                entity.getStatus(),
                entity.getDurationMs(),
                entity.getBrowserOrClient(),
                entity.getFailureReason(),
                shotName,
                shotUrl,
                entity.getExecutedAt(),
                traceName,
                traceUrl,
                entity.getFailureCategory(),
                entity.getHealedLocatorCount(),
                entity.getHealingSummary(),
                entity.getDomDigest());
    }

    private static BugReportSummary toBugSummary(BugReportEntity bug) {
        return new BugReportSummary(
                bug.getId(),
                bug.getBugKey(),
                bug.getProject().getProjectKey(),
                bug.getTestExecution() != null ? bug.getTestExecution().getId() : null,
                bug.getTestExecution() != null && bug.getTestExecution().getTestCase() != null
                        ? bug.getTestExecution().getTestCase().getCaseKey()
                        : null,
                bug.getTitle(),
                bug.getDescription(),
                bug.getSeverity(),
                bug.getStatus(),
                bug.getReportedBy() != null ? bug.getReportedBy().getUsername() : null,
                bug.getCreatedAt(),
                bug.getUpdatedAt());
    }

    private void recordQaFailure(
            AssessmentSnapshot snapshot,
            SentinelUserPrincipal principal,
            String ipAddress,
            String errorMessage) {
        String truncatedReason = (errorMessage != null && !errorMessage.isBlank())
                ? truncate(errorMessage.trim(), 300)
                : "QA execution error";
        transactionTemplate.executeWithoutResult(status -> {
            AssessmentEntity assessment = assessmentRepository.findById(snapshot.assessmentId()).orElse(null);
            UserEntity actor = userRepository.findById(principal.getUserId()).orElse(null);
            if (assessment != null) {
                Map<String, Object> summary = new LinkedHashMap<>(assessment.getSummaryJson());
                summary.put("qaStatus", "FAILED");
                summary.put("qaError", truncatedReason);
                assessment.setSummaryJson(summary);
                assessment.setStatus("FAILED");
                assessment.setCompletedAt(Instant.now());
                assessmentRepository.saveAndFlush(assessment);
            }
            auditService.recordGuaranteed(
                    actor,
                    principal.getUsername(),
                    "QA_EXECUTION_FAILED",
                    "ASSESSMENT",
                    snapshot.assessmentKey(),
                    "FAILURE",
                    ipAddress,
                    Map.of("reason", truncate(truncatedReason, 240)));
        });
        redisStateService.setAssessmentState(
                snapshot.assessmentKey(),
                "FAILED",
                snapshot.mode(),
                snapshot.categories().size(),
                snapshot.projectKey());
    }

    private static long numberOrZero(Object value) {
        return value instanceof Number n ? n.longValue() : 0L;
    }

    private static String truncate(String value, int maxLen) {
        return value.length() <= maxLen ? value : value.substring(0, maxLen);
    }

    private record AssessmentSnapshot(
            Long assessmentId,
            String assessmentKey,
            String projectKey,
            String targetUrl,
            String mode,
            Set<String> categories,
            String parentAssessmentKey,
            Map<String, String> parentCheckStatuses,
            String trackedJobKey) {
    }
}
