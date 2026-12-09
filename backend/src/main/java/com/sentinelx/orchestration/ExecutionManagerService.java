package com.sentinelx.orchestration;

import com.sentinelx.authentication.AuditService;
import com.sentinelx.authentication.JwtTokenService;
import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.authentication.TenantAccessService;
import com.sentinelx.common.ConflictException;
import com.sentinelx.common.ResourceNotFoundException;
import com.sentinelx.common.ScopeViolationException;
import com.sentinelx.orchestration.QaProbeExecutor.CollectedArtifact;
import com.sentinelx.orchestration.QaProbeExecutor.DetectedDefect;
import com.sentinelx.orchestration.QaProbeExecutor.ExecutedCheck;
import com.sentinelx.orchestration.QaProbeExecutor.ProbeBatchOutcome;
import com.sentinelx.orchestration.dto.ExecutionJobDtos.AgentJobArtifactPayload;
import com.sentinelx.orchestration.dto.ExecutionJobDtos.AgentJobCheckPayload;
import com.sentinelx.orchestration.dto.ExecutionJobDtos.AgentJobResultRequest;
import com.sentinelx.orchestration.dto.ExecutionJobDtos.AgentLeasedJobPayload;
import com.sentinelx.orchestration.dto.ExecutionJobDtos.ExecutionJobSummary;
import com.sentinelx.orchestration.dto.ExecutionJobDtos.JourneyStepPayload;
import com.sentinelx.orchestration.dto.ExecutionJobDtos.SubmitExecutionJobRequest;
import com.sentinelx.persistence.entity.AssessmentEntity;
import com.sentinelx.persistence.entity.AssetEntity;
import com.sentinelx.persistence.entity.BugReportEntity;
import com.sentinelx.persistence.entity.ExecutionJobEntity;
import com.sentinelx.persistence.entity.OrganizationEntity;
import com.sentinelx.persistence.entity.ProjectEntity;
import com.sentinelx.persistence.entity.RunnerAgentEntity;
import com.sentinelx.persistence.entity.TestCaseEntity;
import com.sentinelx.persistence.entity.TestExecutionEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.redis.RedisStateService;
import com.sentinelx.persistence.repository.AssessmentRepository;
import com.sentinelx.persistence.repository.AssetRepository;
import com.sentinelx.persistence.repository.BugReportRepository;
import com.sentinelx.persistence.repository.ExecutionJobRepository;
import com.sentinelx.persistence.repository.ProjectRepository;
import com.sentinelx.persistence.repository.RunnerAgentRepository;
import com.sentinelx.persistence.repository.TestCaseRepository;
import com.sentinelx.persistence.repository.TestExecutionRepository;
import com.sentinelx.persistence.repository.UserRepository;
import jakarta.annotation.PreDestroy;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Coordinates ephemeral sandbox QA jobs, concurrency quotas, agent leases, timeouts, and evidence ingestion.
 */
@Service
public class ExecutionManagerService {

    private static final Logger log = LoggerFactory.getLogger(ExecutionManagerService.class);
    private static final Set<String> ACTIVE_JOB_STATUSES = Set.of("QUEUED", "LEASED", "RUNNING");
    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();

    private final ExecutionJobRepository executionJobRepository;
    private final AssessmentRepository assessmentRepository;
    private final ProjectRepository projectRepository;
    private final AssetRepository assetRepository;
    private final RunnerAgentRepository runnerAgentRepository;
    private final TestCaseRepository testCaseRepository;
    private final TestExecutionRepository testExecutionRepository;
    private final BugReportRepository bugReportRepository;
    private final UserRepository userRepository;
    private final TenantAccessService tenantAccessService;
    private final TargetScopeService targetScopeService;
    private final JwtTokenService jwtTokenService;
    private final AuditService auditService;
    private final RedisStateService redisStateService;
    private final QaProbeExecutor probeExecutor;
    private final EvidenceCollectorService evidenceCollectorService;
    private final TransactionTemplate transactionTemplate;
    private final ObjectProvider<SecurityEngineClient> securityEngineClientProvider;
    private final ExecutorService asyncExecutor = Executors.newFixedThreadPool(4);
    private final SecureRandom secureRandom = new SecureRandom();

    public ExecutionManagerService(
            ExecutionJobRepository executionJobRepository,
            AssessmentRepository assessmentRepository,
            ProjectRepository projectRepository,
            AssetRepository assetRepository,
            RunnerAgentRepository runnerAgentRepository,
            TestCaseRepository testCaseRepository,
            TestExecutionRepository testExecutionRepository,
            BugReportRepository bugReportRepository,
            UserRepository userRepository,
            TenantAccessService tenantAccessService,
            TargetScopeService targetScopeService,
            JwtTokenService jwtTokenService,
            AuditService auditService,
            RedisStateService redisStateService,
            QaProbeExecutor probeExecutor,
            EvidenceCollectorService evidenceCollectorService,
            TransactionTemplate transactionTemplate) {
        this(
                executionJobRepository,
                assessmentRepository,
                projectRepository,
                assetRepository,
                runnerAgentRepository,
                testCaseRepository,
                testExecutionRepository,
                bugReportRepository,
                userRepository,
                tenantAccessService,
                targetScopeService,
                jwtTokenService,
                auditService,
                redisStateService,
                probeExecutor,
                evidenceCollectorService,
                transactionTemplate,
                null);
    }

    @Autowired
    public ExecutionManagerService(
            ExecutionJobRepository executionJobRepository,
            AssessmentRepository assessmentRepository,
            ProjectRepository projectRepository,
            AssetRepository assetRepository,
            RunnerAgentRepository runnerAgentRepository,
            TestCaseRepository testCaseRepository,
            TestExecutionRepository testExecutionRepository,
            BugReportRepository bugReportRepository,
            UserRepository userRepository,
            TenantAccessService tenantAccessService,
            TargetScopeService targetScopeService,
            JwtTokenService jwtTokenService,
            AuditService auditService,
            RedisStateService redisStateService,
            QaProbeExecutor probeExecutor,
            EvidenceCollectorService evidenceCollectorService,
            TransactionTemplate transactionTemplate,
            ObjectProvider<SecurityEngineClient> securityEngineClientProvider) {
        this.executionJobRepository = executionJobRepository;
        this.assessmentRepository = assessmentRepository;
        this.projectRepository = projectRepository;
        this.assetRepository = assetRepository;
        this.runnerAgentRepository = runnerAgentRepository;
        this.testCaseRepository = testCaseRepository;
        this.testExecutionRepository = testExecutionRepository;
        this.bugReportRepository = bugReportRepository;
        this.userRepository = userRepository;
        this.tenantAccessService = tenantAccessService;
        this.targetScopeService = targetScopeService;
        this.jwtTokenService = jwtTokenService;
        this.auditService = auditService;
        this.redisStateService = redisStateService;
        this.probeExecutor = probeExecutor;
        this.evidenceCollectorService = evidenceCollectorService;
        this.transactionTemplate = transactionTemplate;
        this.securityEngineClientProvider = securityEngineClientProvider;
    }

    @PreDestroy
    void shutdownExecutor() {
        asyncExecutor.shutdownNow();
    }

    /**
     * Submits a scoped execution job into the queue (self-hosted agent lease or async sandbox worker).
     */
    public ExecutionJobSummary submitJob(
            String assessmentKey,
            SubmitExecutionJobRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        SubmissionContext ctx = Objects.requireNonNull(transactionTemplate.execute(status -> {
            AssessmentEntity assessment = findAssessmentOrThrow(assessmentKey);
            ProjectEntity project = assessment.getProject();
            tenantAccessService.requireProjectAssess(project, principal);
            OrganizationEntity org = project.getOrganization();
            if (org == null) {
                throw new ConflictException("Execution jobs require an organization-scoped project");
            }
            enforceOrganizationQuota(org);

            AssetEntity asset = assessment.getAsset();
            if (!asset.isAuthorized() || asset.getAuthorizationRef() == null
                    || asset.getAuthorizationRef().isBlank()) {
                throw new ScopeViolationException(
                        "Target asset '" + asset.getName() + "' is not authorized for execution");
            }
            if ("BLACK_BOX".equals(assessment.getMode()) || "FULL".equals(assessment.getMode())) {
                targetScopeService.assertAuthorized(
                        asset.getBaseUrlOrHost(), project.getProjectKey(), principal, ipAddress);
            }

            String targetMode = normalizeExecutionTarget(request != null ? request.executionTarget() : null);
            String jobType = normalizeJobType(request != null ? request.jobType() : null);
            RunnerAgentEntity assignedAgent = null;
            if (request != null && request.agentKey() != null && !request.agentKey().isBlank()) {
                String cleanKey = request.agentKey().trim().toLowerCase(Locale.ROOT);
                assignedAgent = runnerAgentRepository.findByAgentKey(cleanKey)
                        .orElseThrow(() -> new ResourceNotFoundException("Runner agent not found: " + cleanKey));
                if (!assignedAgent.getOrganization().getId().equals(org.getId())) {
                    throw new AccessDeniedException(
                            "Runner agent " + cleanKey + " belongs to a different organization");
                }
                if (assignedAgent.isRevoked() || assignedAgent.isTokenExpired()) {
                    throw new ConflictException("Runner agent " + cleanKey + " is revoked or expired");
                }
                if ("CONTROL_PLANE_SANDBOX".equals(targetMode)) {
                    targetMode = "SELF_HOSTED_AGENT";
                }
            }

            int timeoutSec = request != null && request.timeoutSeconds() != null ? request.timeoutSeconds() : 120;
            int maxRetries = request != null && request.maxRetries() != null ? request.maxRetries() : 1;
            String priority = normalizePriority(request != null ? request.priority() : null);
            UserEntity actor = userRepository.findById(principal.getUserId()).orElse(null);

            ExecutionJobEntity job = new ExecutionJobEntity();
            job.setJobKey("JOB-" + UUID.randomUUID().toString().replace("-", "")
                    .substring(0, 10).toUpperCase(Locale.ROOT));
            job.setOrganization(org);
            job.setProject(project);
            job.setAssessment(assessment);
            job.setAssignedAgent(assignedAgent);
            job.setJobType(jobType);
            job.setExecutionTarget(targetMode);
            job.setStatus("QUEUED");
            job.setPriority(priority);
            job.setTimeoutSeconds(timeoutSec);
            job.setMaxRetries(maxRetries);
            job.setSandboxPolicyJson(
                    buildSandboxPolicyMap(targetMode, jobType, timeoutSec, assessment.getMode()));
            job.setRequestPayloadJson(buildRequestPayload(request));
            job.setCreatedByUsername(principal.getUsername());
            ExecutionJobEntity saved = executionJobRepository.saveAndFlush(job);

            auditService.record(
                    actor,
                    principal.getUsername(),
                    "EXECUTION_JOB_QUEUED",
                    "EXECUTION_JOB",
                    saved.getJobKey(),
                    "SUCCESS",
                    ipAddress,
                    Map.of(
                            "assessmentKey", assessment.getAssessmentKey(),
                            "jobType", jobType,
                            "executionTarget", targetMode));
            return new SubmissionContext(saved.getId(), saved.getJobKey(), targetMode,
                    assessment.getAssessmentKey(), project.getProjectKey(), toJobSummary(saved));
        }));

        safeSetJobRedis(ctx.jobKey(), ctx.executionTarget(), "QUEUED", "Job queued");

        if (!"SELF_HOSTED_AGENT".equals(ctx.executionTarget())) {
            asyncExecutor.submit(() -> executeLocalSandboxJobAsync(ctx.jobKey(), ipAddress));
        }
        return ctx.summary();
    }

    /**
     * Tracks an inline synchronous execution batch under quota and sandbox policy audit controls.
     */
    @Transactional
    public String startInlineJob(
            AssessmentEntity assessment,
            String jobType,
            Map<String, Object> requestPayload,
            String username) {
        OrganizationEntity org = assessment.getProject().getOrganization();
        if (org != null) {
            enforceOrganizationQuota(org);
        } else {
            return null;
        }
        ExecutionJobEntity job = new ExecutionJobEntity();
        job.setJobKey("JOB-" + UUID.randomUUID().toString().replace("-", "")
                .substring(0, 10).toUpperCase(Locale.ROOT));
        job.setOrganization(org);
        job.setProject(assessment.getProject());
        job.setAssessment(assessment);
        job.setJobType(normalizeJobType(jobType));
        job.setExecutionTarget("CONTROL_PLANE_SANDBOX");
        job.setStatus("RUNNING");
        job.setPriority("HIGH");
        job.setAttemptCount(1);
        job.setMaxRetries(0);
        job.setTimeoutSeconds(120);
        job.setStartedAt(Instant.now());
        job.setSandboxPolicyJson(
                buildSandboxPolicyMap("CONTROL_PLANE_SANDBOX", job.getJobType(), 120, assessment.getMode()));
        job.setRequestPayloadJson(requestPayload == null ? Map.of() : requestPayload);
        job.setCreatedByUsername(username);
        ExecutionJobEntity saved = executionJobRepository.saveAndFlush(job);
        safeSetJobRedis(saved.getJobKey(), saved.getJobType(), "RUNNING", "Executing inline QA batch");
        return saved.getJobKey();
    }

    @Transactional
    public void completeInlineJob(
            String jobKey,
            boolean failed,
            String failureReason,
            Map<String, Object> resultSummary) {
        if (jobKey == null || jobKey.isBlank()) {
            return;
        }
        executionJobRepository.findByJobKey(jobKey).ifPresent(job -> {
            job.setStatus(failed ? "FAILED" : "COMPLETED");
            job.setFailureReason(failureReason);
            job.setResultSummaryJson(resultSummary == null ? Map.of() : resultSummary);
            job.setCompletedAt(Instant.now());
            executionJobRepository.saveAndFlush(job);
            safeSetJobRedis(jobKey, job.getJobType(), job.getStatus(),
                    failed ? (failureReason == null ? "Execution failed" : failureReason) : "Completed cleanly");
        });
    }

    @Transactional(readOnly = true)
    public List<ExecutionJobSummary> listProjectJobs(String projectKey, SentinelUserPrincipal principal) {
        ProjectEntity project = projectRepository.findByProjectKey(projectKey.trim().toUpperCase(Locale.ROOT))
                .orElseThrow(() -> new ResourceNotFoundException("Project not found: " + projectKey));
        tenantAccessService.requireProjectRead(project, principal);
        return executionJobRepository.findByProjectIdOrderByCreatedAtDesc(project.getId()).stream()
                .map(ExecutionManagerService::toJobSummary)
                .toList();
    }

    @Transactional(readOnly = true)
    public ExecutionJobSummary getJob(String jobKey, SentinelUserPrincipal principal) {
        ExecutionJobEntity job = findJobOrThrow(jobKey);
        tenantAccessService.requireProjectRead(job.getProject(), principal);
        return toJobSummary(job);
    }

    @Transactional
    public ExecutionJobSummary cancelJob(
            String jobKey, SentinelUserPrincipal principal, String ipAddress) {
        ExecutionJobEntity job = findJobOrThrow(jobKey);
        tenantAccessService.requireProjectAssess(job.getProject(), principal);
        if (!ACTIVE_JOB_STATUSES.contains(job.getStatus())) {
            throw new ConflictException("Execution job " + job.getJobKey() + " is already " + job.getStatus());
        }
        job.setStatus("CANCELLED");
        job.setFailureReason("Cancelled by user " + principal.getUsername());
        job.setLeaseTokenHash(null);
        job.setCompletedAt(Instant.now());
        releaseAgentSlot(job.getAssignedAgent());
        ExecutionJobEntity saved = executionJobRepository.saveAndFlush(job);
        safeSetJobRedis(saved.getJobKey(), saved.getJobType(), "CANCELLED", "Cancelled");
        UserEntity actor = userRepository.findById(principal.getUserId()).orElse(null);
        auditService.record(
                actor,
                principal.getUsername(),
                "EXECUTION_JOB_CANCELLED",
                "EXECUTION_JOB",
                saved.getJobKey(),
                "SUCCESS",
                ipAddress,
                Map.of("projectKey", saved.getProject().getProjectKey()));
        return toJobSummary(saved);
    }

    /**
     * Atomically leases the oldest queued job matching this authenticated agent's organization and capacity.
     */
    @Transactional
    public AgentLeasedJobPayload pollNextJobForAgent(RunnerAgentEntity agent) {
        if (agent.isRevoked() || agent.isTokenExpired()) {
            throw new AccessDeniedException("Runner agent credential is revoked or expired");
        }
        if (agent.getCurrentActiveJobs() >= agent.getMaxConcurrentJobs()) {
            return null;
        }
        List<ExecutionJobEntity> candidates = executionJobRepository
                .findByOrganizationIdAndExecutionTargetAndStatusOrderByQueuedAtAsc(
                        agent.getOrganization().getId(), "SELF_HOSTED_AGENT", "QUEUED");
        ExecutionJobEntity chosen = null;
        for (ExecutionJobEntity candidate : candidates) {
            if (candidate.getAssignedAgent() == null
                    || candidate.getAssignedAgent().getId().equals(agent.getId())) {
                chosen = candidate;
                break;
            }
        }
        if (chosen == null) {
            return null;
        }

        byte[] rawLease = new byte[24];
        secureRandom.nextBytes(rawLease);
        String plaintextLease = "sx_lease_" + URL_ENCODER.encodeToString(rawLease);

        Instant now = Instant.now();
        chosen.setAssignedAgent(agent);
        chosen.setStatus("LEASED");
        chosen.setAttemptCount(chosen.getAttemptCount() + 1);
        chosen.setLeaseTokenHash(jwtTokenService.sha256Hex(plaintextLease));
        chosen.setLeasedAt(now);
        chosen.setStartedAt(now);
        chosen.setLeaseExpiresAt(now.plusSeconds(Math.max(30, chosen.getTimeoutSeconds() + 30L)));
        ExecutionJobEntity savedJob = executionJobRepository.saveAndFlush(chosen);

        agent.setCurrentActiveJobs(agent.getCurrentActiveJobs() + 1);
        agent.setStatus("BUSY");
        runnerAgentRepository.saveAndFlush(agent);

        List<String> authorizedTargets = assetRepository
                .findByProjectIdAndAuthorizedTrue(savedJob.getProject().getId())
                .stream()
                .map(AssetEntity::getBaseUrlOrHost)
                .toList();
        String targetUrl = savedJob.getAssessment().getAsset().getBaseUrlOrHost();
        safeSetJobRedis(savedJob.getJobKey(), savedJob.getJobType(), "LEASED",
                "Leased to agent " + agent.getAgentKey());

        return new AgentLeasedJobPayload(
                toJobSummary(savedJob),
                plaintextLease,
                targetUrl,
                authorizedTargets,
                savedJob.getSandboxPolicyJson());
    }

    /**
     * Ingests checks and collected artifacts from a self-hosted agent after verifying scoped single-use lease.
     */
    @Transactional
    public ExecutionJobSummary submitAgentJobResult(
            RunnerAgentEntity agent,
            String jobKey,
            AgentJobResultRequest request,
            String ipAddress) {
        ExecutionJobEntity job = findJobOrThrow(jobKey);
        if (!job.getOrganization().getId().equals(agent.getOrganization().getId())) {
            throw new AccessDeniedException("Multi-tenant isolation block: job belongs to another organization");
        }
        if (job.getAssignedAgent() == null || !job.getAssignedAgent().getId().equals(agent.getId())) {
            throw new AccessDeniedException("Job is not leased to agent " + agent.getAgentKey());
        }
        if (job.getLeaseTokenHash() == null || request.leaseToken() == null) {
            throw new BadCredentialsException("Missing or already consumed job lease token");
        }
        String presentedHash = jwtTokenService.sha256Hex(request.leaseToken().trim());
        boolean leaseOk = MessageDigest.isEqual(
                presentedHash.getBytes(StandardCharsets.UTF_8),
                job.getLeaseTokenHash().getBytes(StandardCharsets.UTF_8));
        if (!leaseOk) {
            throw new BadCredentialsException("Invalid job lease token");
        }

        AssessmentEntity assessment = job.getAssessment();
        ProjectEntity project = job.getProject();
        AssetEntity asset = assessment.getAsset();
        String batchId = "AGENT-" + job.getJobKey();
        TestExecutionEntity lastExec = null;

        if (request.checks() != null) {
            for (AgentJobCheckPayload check : request.checks()) {
                TestCaseEntity tc = testCaseRepository.findByProjectIdAndCaseKey(project.getId(), check.caseKey())
                        .orElseGet(() -> {
                            TestCaseEntity n = new TestCaseEntity();
                            n.setProject(project);
                            n.setCaseKey(check.caseKey());
                            n.setTitle(check.title() == null || check.title().isBlank()
                                    ? check.caseKey()
                                    : check.title());
                            n.setSuiteType(check.suiteType() == null || check.suiteType().isBlank()
                                    ? "UI"
                                    : check.suiteType());
                            n.setPriority(check.priority() == null || check.priority().isBlank()
                                    ? "P1"
                                    : check.priority());
                            n.setAutomated(true);
                            n.setActive(true);
                            return testCaseRepository.saveAndFlush(n);
                        });
                TestExecutionEntity exec = new TestExecutionEntity();
                exec.setTestCase(tc);
                exec.setAsset(asset);
                exec.setAssessment(assessment);
                exec.setExecutionBatchId(batchId);
                exec.setStatus(normalizeCheckStatus(check.status()));
                exec.setDurationMs(Math.max(1L, check.durationMs()));
                exec.setBrowserOrClient(check.browserOrClient() == null
                        ? "Agent:" + agent.getAgentKey()
                        : check.browserOrClient());
                exec.setFailureReason(check.failureReason());
                lastExec = testExecutionRepository.saveAndFlush(exec);
            }
        }

        if (request.artifacts() != null) {
            for (AgentJobArtifactPayload art : request.artifacts()) {
                evidenceCollectorService.recordInlineArtifact(
                        assessment,
                        job,
                        lastExec,
                        art.artifactType(),
                        art.fileName(),
                        art.contentType(),
                        art.inlineText());
            }
        }

        String finalStatus = "FAILED".equalsIgnoreCase(request.status()) ? "FAILED" : "COMPLETED";
        job.setStatus(finalStatus);
        job.setFailureReason(request.failureReason());
        job.setLeaseTokenHash(null);
        job.setCompletedAt(Instant.now());
        Map<String, Object> resultMeta = new LinkedHashMap<>();
        if (request.summary() != null) {
            resultMeta.putAll(request.summary());
        }
        resultMeta.put("executionMode", request.executionMode() != null ? request.executionMode() : "AGENT_SANDBOX");
        resultMeta.put("containerName", request.containerName() != null ? request.containerName() : "none");
        resultMeta.put("destroyed", Boolean.TRUE.equals(request.destroyed()));
        resultMeta.put("durationMs", request.durationMs());
        job.setResultSummaryJson(resultMeta);
        ExecutionJobEntity savedJob = executionJobRepository.saveAndFlush(job);

        releaseAgentSlot(agent);
        safeSetJobRedis(savedJob.getJobKey(), savedJob.getJobType(), finalStatus,
                "Reported by agent " + agent.getAgentKey());

        auditService.record(
                null,
                "agent:" + agent.getAgentKey(),
                "AGENT_JOB_RESULT_SUBMITTED",
                "EXECUTION_JOB",
                savedJob.getJobKey(),
                "FAILED".equals(finalStatus) ? "FAILURE" : "SUCCESS",
                ipAddress,
                Map.of("projectKey", project.getProjectKey(), "status", finalStatus));
        return toJobSummary(savedJob);
    }

    /**
     * Scheduled watchdog reclaiming expired agent leases and marking stale runner agents offline.
     */
    @Scheduled(fixedDelay = 30_000L)
    @Transactional
    public void reclaimStaleLeasesAndHeartbeats() {
        Instant now = Instant.now();
        for (ExecutionJobEntity leased : executionJobRepository.findByStatusAndLeaseExpiresAtBefore("LEASED", now)) {
            releaseAgentSlot(leased.getAssignedAgent());
            leased.setLeaseTokenHash(null);
            if (leased.getAttemptCount() <= leased.getMaxRetries()) {
                leased.setStatus("QUEUED");
                leased.setAssignedAgent(null);
                leased.setFailureReason("Lease expired before completion; re-queued automatically");
            } else {
                leased.setStatus("TIMED_OUT");
                leased.setCompletedAt(now);
                leased.setFailureReason("Agent lease expired and retry budget exhausted");
            }
            executionJobRepository.save(leased);
        }

        for (RunnerAgentEntity staleAgent : runnerAgentRepository.findByStatusInAndLastHeartbeatAtBefore(
                List.of("ONLINE", "BUSY", "IDLE"), now.minusSeconds(90))) {
            staleAgent.setStatus("OFFLINE");
            runnerAgentRepository.save(staleAgent);
        }
    }

    private void executeLocalSandboxJobAsync(String jobKey, String ipAddress) {
        try {
            JobRunPlan plan = transactionTemplate.execute(status -> {
                ExecutionJobEntity job = executionJobRepository.findByJobKey(jobKey).orElse(null);
                if (job == null || "CANCELLED".equals(job.getStatus())) {
                    return null;
                }
                job.setStatus("RUNNING");
                job.setAttemptCount(job.getAttemptCount() + 1);
                job.setStartedAt(Instant.now());
                executionJobRepository.saveAndFlush(job);

                AssessmentEntity asm = job.getAssessment();
                return new JobRunPlan(
                        job.getId(),
                        job.getJobKey(),
                        asm.getId(),
                        asm.getAssessmentKey(),
                        asm.getMode(),
                        asm.getAsset().getBaseUrlOrHost(),
                        Set.copyOf(asm.getCategoriesJson()),
                        job.getRequestPayloadJson(),
                        job.getJobType(),
                        job.getExecutionTarget(),
                        Math.max(10, job.getTimeoutSeconds()));
            });
            if (plan == null) {
                return;
            }
            if ("EPHEMERAL_CONTAINER".equals(plan.executionTarget())) {
                SecurityEngineClient client = securityEngineClientProvider != null
                        ? securityEngineClientProvider.getIfAvailable()
                        : null;
                if (client == null) {
                    completeInlineJob(
                            jobKey,
                            true,
                            "Container isolation required (EPHEMERAL_CONTAINER) but SecurityEngineClient is unavailable",
                            Map.of("error", "SecurityEngineClient unavailable"));
                    return;
                }
                client.executeSandboxProbe(
                        true,
                        "SANDBOX_SELF_CHECK",
                        plan.targetUrl(),
                        plan.targetUrl() != null ? List.of(plan.targetUrl()) : List.of(),
                        Math.min(plan.timeoutSeconds(), 180));
                safeSetJobRedis(jobKey, "QA_ASYNC", "RUNNING", "Running with verified container sandbox");
            } else {
                safeSetJobRedis(
                        jobKey,
                        "QA_ASYNC",
                        "RUNNING",
                        "Executing scope-guarded control-plane QA probes (in-process)");
            }

            Map<String, Object> req = plan.payload();
            long p95Budget = req.get("p95BudgetMs") instanceof Number n ? n.longValue() : 2000L;
            boolean shot = !Boolean.FALSE.equals(req.get("captureScreenshot"));
            boolean needsUiBrowser = plan.categories().stream().anyMatch(cat -> Set.of(
                    "FUNCTIONAL_QA",
                    "UI_TESTING",
                    "ACCESSIBILITY_TESTING",
                    "COMPATIBILITY_TESTING").contains(cat));
            boolean browser = req.get("enableBrowserCapture") instanceof Boolean b
                    ? b
                    : needsUiBrowser;
            boolean trace = req.get("captureTrace") instanceof Boolean t
                    ? t
                    : (browser && shot);
            boolean multi = req.get("executeMultiStepJourney") instanceof Boolean m
                    ? m
                    : browser;
            String uiEngine = req.get("uiEngine") instanceof String s ? s : "PLAYWRIGHT";
            String openApiUrl = req.get("openApiSpecUrl") instanceof String s ? s : null;
            boolean runMut = Boolean.TRUE.equals(req.get("runApiMutations"));
            List<JourneyStepPayload> steps = extractJourneySteps(req.get("journeySteps"));

            CompletableFuture<ProbeBatchOutcome> future = CompletableFuture.supplyAsync(() ->
                    probeExecutor.executeProbes(
                            plan.assessmentKey(),
                            plan.mode(),
                            plan.targetUrl(),
                            plan.categories(),
                            p95Budget,
                            shot,
                            browser,
                            null,
                            trace,
                            multi,
                            Map.of(),
                            uiEngine,
                            steps,
                            openApiUrl,
                            runMut));
            ProbeBatchOutcome outcome;
            try {
                outcome = future.get(plan.timeoutSeconds(), TimeUnit.SECONDS);
            } catch (TimeoutException timeoutEx) {
                future.cancel(true);
                markJobTimedOut(jobKey, "Execution timed out after " + plan.timeoutSeconds() + "s");
                return;
            } catch (ExecutionException execEx) {
                Throwable cause = execEx.getCause() != null ? execEx.getCause() : execEx;
                throw new IllegalStateException(cause.getMessage(), cause);
            }

            transactionTemplate.executeWithoutResult(status -> {
                ExecutionJobEntity job = executionJobRepository.findByJobKey(jobKey).orElse(null);
                AssessmentEntity asm = assessmentRepository.findById(plan.assessmentId()).orElse(null);
                if (job == null || asm == null || "CANCELLED".equals(job.getStatus())) {
                    return;
                }
                ProjectEntity project = asm.getProject();
                AssetEntity asset = asm.getAsset();
                String batchId = "JOB-" + job.getJobKey();
                TestExecutionEntity firstExec = null;

                for (ExecutedCheck check : outcome.checks()) {
                    TestCaseEntity tc = testCaseRepository.findByProjectIdAndCaseKey(project.getId(), check.caseKey())
                            .orElseGet(() -> {
                                TestCaseEntity n = new TestCaseEntity();
                                n.setProject(project);
                                n.setCaseKey(check.caseKey());
                                n.setTitle(check.title());
                                n.setSuiteType(check.suiteType());
                                n.setPriority(check.priority());
                                n.setAutomated(true);
                                n.setActive(true);
                                return testCaseRepository.saveAndFlush(n);
                            });
                    TestExecutionEntity exec = new TestExecutionEntity();
                    exec.setTestCase(tc);
                    exec.setAsset(asset);
                    exec.setAssessment(asm);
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
                    TestExecutionEntity savedExec = testExecutionRepository.saveAndFlush(exec);
                    if (firstExec == null) {
                        firstExec = savedExec;
                    }
                }

                for (DetectedDefect defect : outcome.defects()) {
                    BugReportEntity bug = new BugReportEntity();
                    bug.setProject(project);
                    bug.setBugKey("BUG-" + UUID.randomUUID().toString()
                            .replace("-", "").substring(0, 8).toUpperCase(Locale.ROOT));
                    bug.setStatus("OPEN");
                    bug.setTitle(defect.title().length() > 195
                            ? defect.title().substring(0, 195)
                            : defect.title());
                    bug.setDescription(defect.description());
                    bug.setSeverity(defect.severity());
                    bug.setTestExecution(firstExec);
                    bugReportRepository.saveAndFlush(bug);
                }

                for (CollectedArtifact art : outcome.artifacts()) {
                    if (art.inlineContent() != null) {
                        evidenceCollectorService.recordInlineArtifact(
                                asm, job, firstExec, art.artifactType(),
                                art.fileName(), art.contentType(), art.inlineContent());
                    } else {
                        evidenceCollectorService.recordLocalFileArtifact(
                                asm, job, firstExec, art.artifactType(),
                                art.fileName(), art.contentType(), art.localPath());
                    }
                }

                job.setStatus("COMPLETED");
                job.setCompletedAt(Instant.now());
                Map<String, Object> resultMap = new LinkedHashMap<>();
                resultMap.put("passedCount", outcome.passedCount());
                resultMap.put("failedCount", outcome.failedCount());
                resultMap.put("skippedCount", outcome.skippedCount());
                resultMap.put("durationMs", outcome.totalDurationMs());
                resultMap.put("p95LatencyMs", outcome.p95LatencyMs());
                if (outcome.accessibilityScore() != null) {
                    resultMap.put("accessibilityScore", outcome.accessibilityScore());
                }
                job.setResultSummaryJson(resultMap);
                executionJobRepository.saveAndFlush(job);
                auditService.record(
                        null,
                        "sandbox-worker",
                        "EXECUTION_JOB_COMPLETED",
                        "EXECUTION_JOB",
                        job.getJobKey(),
                        "SUCCESS",
                        ipAddress,
                        Map.of(
                                "projectKey", project.getProjectKey(),
                                "passedCount", outcome.passedCount(),
                                "failedCount", outcome.failedCount()));
            });
            safeSetJobRedis(jobKey, "QA_ASYNC", "COMPLETED", "Async QA job finished");
        } catch (Exception ex) {
            log.warn("Async job {} failed: {}", jobKey, ex.getMessage());
            completeInlineJob(jobKey, true, ex.getMessage(), Map.of("error", String.valueOf(ex.getMessage())));
        }
    }

    private void enforceOrganizationQuota(OrganizationEntity org) {
        long activeCount = executionJobRepository.countByOrganizationIdAndStatusIn(org.getId(), ACTIVE_JOB_STATUSES);
        int maxAllowed = switch ((org.getPlanTier() == null ? "DEVELOPER" : org.getPlanTier().toUpperCase(Locale.ROOT))) {
            case "ENTERPRISE" -> 25;
            case "TEAM" -> 8;
            default -> 3;
        };
        if (activeCount >= maxAllowed) {
            throw new ConflictException(
                    "Organization execution quota reached (" + activeCount + "/" + maxAllowed
                            + " active jobs for plan " + org.getPlanTier() + ")");
        }
    }

    private void releaseAgentSlot(RunnerAgentEntity agent) {
        if (agent == null) {
            return;
        }
        int next = Math.max(0, agent.getCurrentActiveJobs() - 1);
        agent.setCurrentActiveJobs(next);
        if (!agent.isRevoked() && !"OFFLINE".equals(agent.getStatus())) {
            agent.setStatus(next == 0 ? "IDLE" : "BUSY");
        }
        runnerAgentRepository.saveAndFlush(agent);
    }

    private ExecutionJobEntity findJobOrThrow(String jobKey) {
        String key = jobKey.trim().toUpperCase(Locale.ROOT);
        return executionJobRepository.findByJobKey(key)
                .orElseThrow(() -> new ResourceNotFoundException("Execution job not found: " + key));
    }

    private AssessmentEntity findAssessmentOrThrow(String assessmentKey) {
        String key = assessmentKey.trim().toUpperCase(Locale.ROOT);
        return assessmentRepository.findByAssessmentKey(key)
                .orElseThrow(() -> new ResourceNotFoundException("Assessment not found: " + key));
    }

    private void safeSetJobRedis(String jobKey, String jobType, String status, String message) {
        try {
            redisStateService.setJobStatus(jobKey, jobType, status, jobKey, message);
        } catch (RuntimeException ex) {
            log.debug("Redis job state update skipped for {}: {}", jobKey, ex.getMessage());
        }
    }

    private void markJobTimedOut(String jobKey, String reason) {
        transactionTemplate.executeWithoutResult(status -> executionJobRepository.findByJobKey(jobKey)
                .ifPresent(job -> {
                    job.setStatus("TIMED_OUT");
                    job.setFailureReason(reason);
                    job.setCompletedAt(Instant.now());
                    job.setResultSummaryJson(Map.of("error", reason));
                    executionJobRepository.saveAndFlush(job);
                }));
        safeSetJobRedis(jobKey, "QA_ASYNC", "TIMED_OUT", reason);
    }

    private static Map<String, Object> buildSandboxPolicyMap(
            String executionTarget, String jobType, int timeoutSec, String mode) {
        if ("CONTROL_PLANE_SANDBOX".equals(executionTarget)) {
            return Map.ofEntries(
                    Map.entry("isolationType", "CONTROL_PLANE_JVM_SCOPE_GUARDED"),
                    Map.entry("containerIsolated", false),
                    Map.entry("hostProcess", true),
                    Map.entry("requireDocker", false),
                    Map.entry("networkMode", "BLACK_BOX".equalsIgnoreCase(mode) ? "scoped-http" : "repository"),
                    Map.entry("timeoutSeconds", timeoutSec),
                    Map.entry("jobType", jobType));
        }
        String network = "WHITE_BOX".equalsIgnoreCase(mode) ? "none" : "sentinelx-lab-net";
        return Map.ofEntries(
                Map.entry("isolationType", executionTarget),
                Map.entry("containerIsolated", true),
                Map.entry("requireDocker", "EPHEMERAL_CONTAINER".equals(executionTarget)),
                Map.entry("user", "10001:10001"),
                Map.entry("capDrop", List.of("ALL")),
                Map.entry("readOnlyRoot", true),
                Map.entry("noNewPrivileges", true),
                Map.entry("mountDockerSocket", false),
                Map.entry("cpus", "1.5"),
                Map.entry("memory", "768m"),
                Map.entry("pidsLimit", 256),
                Map.entry("networkMode", network),
                Map.entry("timeoutSeconds", timeoutSec),
                Map.entry("jobType", jobType));
    }

    private static Map<String, Object> buildRequestPayload(SubmitExecutionJobRequest req) {
        Map<String, Object> map = new LinkedHashMap<>();
        if (req == null) {
            return map;
        }
        if (req.uiEngine() != null) {
            map.put("uiEngine", req.uiEngine());
        }
        if (req.captureScreenshot() != null) {
            map.put("captureScreenshot", req.captureScreenshot());
        }
        if (req.enableBrowserCapture() != null) {
            map.put("enableBrowserCapture", req.enableBrowserCapture());
        }
        if (req.captureTrace() != null) {
            map.put("captureTrace", req.captureTrace());
        }
        if (req.executeMultiStepJourney() != null) {
            map.put("executeMultiStepJourney", req.executeMultiStepJourney());
        }
        if (req.p95BudgetMs() != null) {
            map.put("p95BudgetMs", req.p95BudgetMs());
        }
        if (req.openApiSpecUrl() != null) {
            map.put("openApiSpecUrl", req.openApiSpecUrl());
        }
        if (req.runApiMutations() != null) {
            map.put("runApiMutations", req.runApiMutations());
        }
        if (req.journeySteps() != null) {
            map.put("journeyStepCount", req.journeySteps().size());
            List<Map<String, String>> serialized = new java.util.ArrayList<>();
            for (JourneyStepPayload step : req.journeySteps()) {
                Map<String, String> item = new LinkedHashMap<>();
                item.put("action", step.action() != null ? step.action() : "");
                item.put("selector", step.selector() != null ? step.selector() : "");
                item.put("value", step.value() != null ? step.value() : "");
                item.put("expectedText", step.expectedText() != null ? step.expectedText() : "");
                serialized.add(item);
            }
            map.put("journeySteps", serialized);
        }
        return map;
    }

    private static List<JourneyStepPayload> extractJourneySteps(Object raw) {
        if (!(raw instanceof List<?> items) || items.isEmpty()) {
            return List.of();
        }
        List<JourneyStepPayload> steps = new java.util.ArrayList<>();
        for (Object item : items) {
            if (item instanceof Map<?, ?> map) {
                Object action = map.get("action");
                if (action != null && !action.toString().isBlank()) {
                    steps.add(new JourneyStepPayload(
                            action.toString(),
                            map.get("selector") != null ? map.get("selector").toString() : null,
                            map.get("value") != null ? map.get("value").toString() : null,
                            map.get("expectedText") != null ? map.get("expectedText").toString() : null));
                }
            }
        }
        return List.copyOf(steps);
    }

    public static ExecutionJobSummary toJobSummary(ExecutionJobEntity entity) {
        return new ExecutionJobSummary(
                entity.getId(),
                entity.getJobKey(),
                entity.getProject().getProjectKey(),
                entity.getAssessment().getAssessmentKey(),
                entity.getJobType(),
                entity.getExecutionTarget(),
                entity.getAssignedAgent() != null ? entity.getAssignedAgent().getAgentKey() : null,
                entity.getStatus(),
                entity.getPriority(),
                entity.getAttemptCount(),
                entity.getMaxRetries(),
                entity.getTimeoutSeconds(),
                entity.getFailureReason(),
                entity.getSandboxPolicyJson(),
                entity.getResultSummaryJson(),
                entity.getQueuedAt(),
                entity.getLeasedAt(),
                entity.getStartedAt(),
                entity.getCompletedAt());
    }

    private static String normalizeExecutionTarget(String raw) {
        if (raw == null || raw.isBlank()) {
            return "CONTROL_PLANE_SANDBOX";
        }
        String norm = raw.trim().toUpperCase(Locale.ROOT);
        if (Set.of("CONTROL_PLANE_SANDBOX", "EPHEMERAL_CONTAINER", "SELF_HOSTED_AGENT").contains(norm)) {
            return norm;
        }
        throw new IllegalArgumentException(
                "Unsupported executionTarget '" + raw + "'. Allowed: CONTROL_PLANE_SANDBOX, "
                        + "EPHEMERAL_CONTAINER, SELF_HOSTED_AGENT");
    }

    private static String normalizeJobType(String raw) {
        if (raw == null || raw.isBlank()) {
            return "QA_FULL_SUITE";
        }
        return raw.trim().toUpperCase(Locale.ROOT);
    }

    private static String normalizePriority(String raw) {
        if (raw == null || raw.isBlank()) {
            return "NORMAL";
        }
        String norm = raw.trim().toUpperCase(Locale.ROOT);
        return Set.of("CRITICAL", "HIGH", "NORMAL", "LOW").contains(norm) ? norm : "NORMAL";
    }

    private static String normalizeCheckStatus(String raw) {
        String norm = raw == null ? "PASSED" : raw.trim().toUpperCase(Locale.ROOT);
        return Set.of("PASSED", "FAILED", "SKIPPED", "ERROR").contains(norm) ? norm : "FAILED";
    }

    private record SubmissionContext(
            Long jobId,
            String jobKey,
            String executionTarget,
            String assessmentKey,
            String projectKey,
            ExecutionJobSummary summary) {
    }

    private record JobRunPlan(
            Long jobId,
            String jobKey,
            Long assessmentId,
            String assessmentKey,
            String mode,
            String targetUrl,
            Set<String> categories,
            Map<String, Object> payload,
            String jobType,
            String executionTarget,
            int timeoutSeconds) {
    }
}
