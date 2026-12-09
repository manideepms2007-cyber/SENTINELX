package com.sentinelx.orchestration;

import com.sentinelx.authentication.AuditService;
import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.authentication.TenantAccessService;
import com.sentinelx.common.ResourceNotFoundException;
import com.sentinelx.common.ScopeViolationException;
import com.sentinelx.orchestration.SecurityEngineClient.BlackBoxWorkerResponse;
import com.sentinelx.orchestration.SecurityEngineClient.ScannerRunOutput;
import com.sentinelx.orchestration.SecurityEngineClient.WhiteBoxWorkerResponse;
import com.sentinelx.orchestration.SecurityEngineClient.WorkerFinding;
import com.sentinelx.orchestration.dto.SecurityScanDtos.ExecuteDastScanRequest;
import com.sentinelx.orchestration.dto.SecurityScanDtos.ExecuteSecurityScanRequest;
import com.sentinelx.orchestration.dto.SecurityScanDtos.ScanSummary;
import com.sentinelx.orchestration.dto.SecurityScanDtos.ScannerRawEvidenceResponse;
import com.sentinelx.orchestration.dto.SecurityScanDtos.SecurityScanResultResponse;
import com.sentinelx.orchestration.dto.SecurityScanDtos.UpdateVulnerabilityStatusRequest;
import com.sentinelx.orchestration.dto.SecurityScanDtos.VulnerabilitySummary;
import com.sentinelx.persistence.entity.AssessmentEntity;
import com.sentinelx.persistence.entity.AssetEntity;
import com.sentinelx.persistence.entity.ProjectEntity;
import com.sentinelx.persistence.entity.ScanEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.entity.VulnerabilityEntity;
import com.sentinelx.persistence.graph.AssetGraphService;
import com.sentinelx.persistence.mongo.ScanMetadataDocument;
import com.sentinelx.persistence.mongo.ScanMetadataMongoRepository;
import com.sentinelx.persistence.mongo.ScannerOutputDocument;
import com.sentinelx.persistence.mongo.ScannerOutputMongoRepository;
import com.sentinelx.persistence.redis.RedisStateService;
import com.sentinelx.persistence.repository.AssessmentRepository;
import com.sentinelx.persistence.repository.ProjectRepository;
import com.sentinelx.persistence.repository.ScanRepository;
import com.sentinelx.persistence.repository.UserRepository;
import com.sentinelx.persistence.repository.VulnerabilityRepository;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Orchestrates white-box SAST, SCA, and Secret scans across PostgreSQL, MongoDB, Neo4j, and Redis.
 */
@Service
public class SecurityScanService {

    private static final Logger log = LoggerFactory.getLogger(SecurityScanService.class);
    private static final Pattern SHA256_HEX = Pattern.compile("^[a-fA-F0-9]{64}$");
    private static final Set<String> ALLOWED_SEVERITIES = Set.of("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO");

    private final AssessmentRepository assessmentRepository;
    private final ProjectRepository projectRepository;
    private final ScanRepository scanRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final UserRepository userRepository;
    private final ScannerOutputMongoRepository scannerOutputRepository;
    private final ScanMetadataMongoRepository scanMetadataRepository;
    private final TenantAccessService tenantAccessService;
    private final TargetScopeService targetScopeService;
    private final AssetGraphService assetGraphService;
    private final RedisStateService redisStateService;
    private final AuditService auditService;
    private final SecurityEngineClient securityEngineClient;
    private final TransactionTemplate transactionTemplate;

    public SecurityScanService(
            AssessmentRepository assessmentRepository,
            ProjectRepository projectRepository,
            ScanRepository scanRepository,
            VulnerabilityRepository vulnerabilityRepository,
            UserRepository userRepository,
            ScannerOutputMongoRepository scannerOutputRepository,
            ScanMetadataMongoRepository scanMetadataRepository,
            TenantAccessService tenantAccessService,
            TargetScopeService targetScopeService,
            AssetGraphService assetGraphService,
            RedisStateService redisStateService,
            AuditService auditService,
            SecurityEngineClient securityEngineClient,
            TransactionTemplate transactionTemplate) {
        this.assessmentRepository = assessmentRepository;
        this.projectRepository = projectRepository;
        this.scanRepository = scanRepository;
        this.vulnerabilityRepository = vulnerabilityRepository;
        this.userRepository = userRepository;
        this.scannerOutputRepository = scannerOutputRepository;
        this.scanMetadataRepository = scanMetadataRepository;
        this.tenantAccessService = tenantAccessService;
        this.targetScopeService = targetScopeService;
        this.assetGraphService = assetGraphService;
        this.redisStateService = redisStateService;
        this.auditService = auditService;
        this.securityEngineClient = securityEngineClient;
        this.transactionTemplate = transactionTemplate;
    }

    /**
     * Validates scope, dispatches white-box scanning to Python worker outside any DB lock, and persists findings.
     */
    public SecurityScanResultResponse executeSecurityScan(
            String assessmentKey,
            ExecuteSecurityScanRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        String profile = normalizeProfile(request != null ? request.profile() : null);
        List<String> requestedScanners = request != null && request.scanners() != null
                ? request.scanners()
                : List.of();

        ScanPrepSnapshot snapshot = prepareScanSnapshot(
                assessmentKey, false, List.of(), principal, ipAddress);

        redisStateService.setAssessmentState(
                snapshot.assessmentKey(),
                "RUNNING",
                snapshot.mode(),
                snapshot.categories().size(),
                snapshot.projectKey());

        Instant scanStartedAt = Instant.now();
        WhiteBoxWorkerResponse workerResponse;
        try {
            workerResponse = securityEngineClient.executeWhiteBoxScan(
                    snapshot.repositoryUrl(),
                    snapshot.projectKey(),
                    snapshot.authorizedTargets(),
                    snapshot.categories(),
                    requestedScanners,
                    profile);
        } catch (RuntimeException ex) {
            recordWorkerFailure(snapshot, principal, ipAddress, false, ex.getMessage());
            throw ex;
        }

        List<ScannerRunOutput> runs = workerResponse.scannerResults() != null
                ? workerResponse.scannerResults()
                : List.of();
        return persistScanBatchAndSync(
                snapshot,
                principal,
                ipAddress,
                profile,
                false,
                nonBlank(workerResponse.targetHost(), "repository"),
                workerResponse.totalDependencies(),
                workerResponse.totalFindings(),
                runs,
                scanStartedAt);
    }

    /**
     * Validates target scope & endpoints, dispatches black-box DAST/API scans, and persists results.
     */
    public SecurityScanResultResponse executeDastScan(
            String assessmentKey,
            ExecuteDastScanRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        String profile = normalizeProfile(request != null ? request.profile() : null);
        List<String> requestedScanners = request != null && request.scanners() != null
                ? request.scanners()
                : List.of();
        List<String> rawApiEndpoints = request != null && request.apiEndpoints() != null
                ? request.apiEndpoints()
                : List.of();

        ScanPrepSnapshot snapshot = prepareScanSnapshot(
                assessmentKey, true, rawApiEndpoints, principal, ipAddress);

        redisStateService.setAssessmentState(
                snapshot.assessmentKey(),
                "RUNNING",
                snapshot.mode(),
                snapshot.categories().size(),
                snapshot.projectKey());

        Instant scanStartedAt = Instant.now();
        BlackBoxWorkerResponse workerResponse;
        try {
            workerResponse = securityEngineClient.executeBlackBoxScan(
                    snapshot.baseUrlOrHost(),
                    snapshot.projectKey(),
                    snapshot.authorizedTargets(),
                    snapshot.categories(),
                    requestedScanners,
                    profile,
                    snapshot.apiEndpoints());
        } catch (RuntimeException ex) {
            recordWorkerFailure(snapshot, principal, ipAddress, true, ex.getMessage());
            throw ex;
        }

        List<ScannerRunOutput> runs = workerResponse.scannerResults() != null
                ? workerResponse.scannerResults()
                : List.of();
        return persistScanBatchAndSync(
                snapshot,
                principal,
                ipAddress,
                profile,
                true,
                nonBlank(workerResponse.targetHost(), "localhost"),
                0,
                workerResponse.totalFindings(),
                runs,
                scanStartedAt);
    }

    private ScanPrepSnapshot prepareScanSnapshot(
            String assessmentKey,
            boolean blackBoxMode,
            List<String> rawApiEndpoints,
            SentinelUserPrincipal principal,
            String ipAddress) {
        return Objects.requireNonNull(transactionTemplate.execute(status -> {
            AssessmentEntity assessment = findAssessmentOrThrow(assessmentKey);
            ProjectEntity project = assessment.getProject();
            tenantAccessService.requireProjectAssess(project, principal);
            AssetEntity asset = assessment.getAsset();
            UserEntity actor = userRepository.findById(principal.getUserId())
                    .orElseThrow(() -> new ResourceNotFoundException("User not found"));

            if (!asset.isAuthorized() || asset.getAuthorizationRef() == null
                    || asset.getAuthorizationRef().isBlank()) {
                auditService.recordGuaranteed(
                        actor, actor.getUsername(),
                        blackBoxMode ? "DAST_SCAN_BLOCKED" : "SECURITY_SCAN_BLOCKED",
                        "ASSESSMENT", assessment.getAssessmentKey(), "DENIED", ipAddress,
                        Map.of("reason", "ASSET_NOT_AUTHORIZED"));
                throw new ScopeViolationException(
                        "Target asset '" + asset.getName() + "' is not authorized for security scanning");
            }

            List<String> validatedEndpoints = List.of();
            if (blackBoxMode) {
                if ("WHITE_BOX".equals(assessment.getMode())) {
                    throw new IllegalArgumentException(
                            "Black-box DAST/API scanning requires BLACK_BOX or FULL assessment mode");
                }
                targetScopeService.assertAuthorized(
                        asset.getBaseUrlOrHost(), project.getProjectKey(), principal, ipAddress);
                validatedEndpoints = resolveAndAuthorizeEndpoints(
                        asset.getBaseUrlOrHost(), rawApiEndpoints, project.getProjectKey(), principal, ipAddress);
            } else {
                if ("BLACK_BOX".equals(assessment.getMode())) {
                    throw new IllegalArgumentException(
                            "White-box SAST/SCA scanning requires WHITE_BOX or FULL assessment mode");
                }
                String repoUrl = asset.getRepositoryUrl();
                if (repoUrl == null || repoUrl.isBlank()) {
                    throw new IllegalArgumentException(
                            "White-box SAST/SCA scanning requires repositoryUrl on target asset #" + asset.getId());
                }
                targetScopeService.validateCandidateTarget(repoUrl, "REPOSITORY");
            }

            assessment.setStatus("RUNNING");
            if (assessment.getStartedAt() == null) {
                assessment.setStartedAt(Instant.now());
            }
            assessmentRepository.saveAndFlush(assessment);

            List<String> authorizedTargets = new ArrayList<>();
            authorizedTargets.add(asset.getBaseUrlOrHost());
            if (asset.getRepositoryUrl() != null && !asset.getRepositoryUrl().isBlank()) {
                authorizedTargets.add(asset.getRepositoryUrl());
            }

            return new ScanPrepSnapshot(
                    assessment.getId(),
                    assessment.getAssessmentKey(),
                    project.getId(),
                    project.getProjectKey(),
                    project.getName(),
                    asset.getId(),
                    asset.getBaseUrlOrHost(),
                    nonBlank(asset.getRepositoryUrl(), ""),
                    List.copyOf(authorizedTargets),
                    validatedEndpoints,
                    List.copyOf(assessment.getCategoriesJson()),
                    assessment.getMode());
        }));
    }

    private List<String> resolveAndAuthorizeEndpoints(
            String baseUrlOrHost,
            List<String> rawEndpoints,
            String projectKey,
            SentinelUserPrincipal principal,
            String ipAddress) {
        if (rawEndpoints == null || rawEndpoints.isEmpty()) {
            return List.of();
        }
        String normalizedBase = baseUrlOrHost.contains("://") ? baseUrlOrHost : "http://" + baseUrlOrHost;
        URI baseUri = URI.create(normalizedBase);
        List<String> resolved = new ArrayList<>();
        for (String item : rawEndpoints) {
            if (item == null || item.isBlank()) {
                continue;
            }
            String candidate = baseUri.resolve(item.trim()).toString();
            targetScopeService.assertAuthorized(candidate, projectKey, principal, ipAddress);
            resolved.add(candidate);
        }
        return List.copyOf(resolved);
    }

    private SecurityScanResultResponse persistScanBatchAndSync(
            ScanPrepSnapshot snapshot,
            SentinelUserPrincipal principal,
            String ipAddress,
            String profile,
            boolean blackBoxMode,
            String targetHost,
            int totalDependencies,
            int totalFindings,
            List<ScannerRunOutput> runs,
            Instant scanStartedAt) {
        Instant scanCompletedAt = Instant.now();
        List<GraphSyncItem> graphItems = new ArrayList<>();

        SecurityScanResultResponse result = Objects.requireNonNull(transactionTemplate.execute(status -> {
            AssessmentEntity assessment = findAssessmentOrThrow(snapshot.assessmentKey());
            ProjectEntity project = assessment.getProject();
            AssetEntity asset = assessment.getAsset();
            UserEntity actor = userRepository.findById(principal.getUserId())
                    .orElseThrow(() -> new ResourceNotFoundException("User not found"));

            Map<String, Object> summary = new LinkedHashMap<>(assessment.getSummaryJson());
            long sastCount = numberOrZero(summary.get("sastFindings"));
            long scaCount = numberOrZero(summary.get("scaFindings"));
            long secretsCount = numberOrZero(summary.get("secretsFindings"));
            long dastCount = numberOrZero(summary.get("dastFindings"));
            long apiSecCount = numberOrZero(summary.get("apiSecurityFindings"));
            int effectiveDeps = blackBoxMode
                    ? (int) numberOrZero(summary.get("totalDependencies"))
                    : totalDependencies;

            if (blackBoxMode) {
                dastCount = 0L;
                apiSecCount = 0L;
            } else {
                sastCount = 0L;
                scaCount = 0L;
                secretsCount = 0L;
            }

            List<String> executedScanners = new ArrayList<>();
            List<String> failedScanners = new ArrayList<>();
            List<String> fallbackScanners = new ArrayList<>();
            List<String> evidenceWarnings = new ArrayList<>();
            for (ScannerRunOutput run : runs) {
                String scanner = normalizeScanner(run.scanner());
                String scanType = resolveScanType(scanner);
                boolean runFailed = run.exitCode() != 0 || (run.error() != null && !run.error().isBlank());
                String scanStatus = runFailed ? "FAILED" : "COMPLETED";
                executedScanners.add(scanner);
                if (runFailed) {
                    failedScanners.add(scanner);
                }
                if (Boolean.TRUE.equals(run.fallbackUsed())) {
                    fallbackScanners.add(scanner);
                }

                ScanEntity scan = new ScanEntity();
                scan.setProject(project);
                scan.setAsset(asset);
                scan.setAssessment(assessment);
                scan.setScanType(scanType);
                scan.setScannerName(scanner);
                scan.setProfile(profile);
                scan.setStatus(scanStatus);
                scan.setTriggeredBy(actor);
                scan.setStartedAt(scanStartedAt);
                scan.setCompletedAt(scanCompletedAt);
                scan = scanRepository.saveAndFlush(scan);

                String mongoId = persistMongoEvidence(
                        scan, project.getId(), asset.getId(), targetHost, profile, run);
                if (mongoId != null) {
                    scan.setRawEvidenceDocId(mongoId);
                    scanRepository.saveAndFlush(scan);
                } else {
                    evidenceWarnings.add(scanner + ": MongoDB raw evidence unavailable");
                }

                List<WorkerFinding> findings = run.findings() != null ? run.findings() : List.of();
                Set<String> seenRunFingerprints = new java.util.HashSet<>();
                for (WorkerFinding f : findings) {
                    VulnerabilityEntity savedVuln = upsertVulnerability(project, asset, scan, scanner, f);
                    if (seenRunFingerprints.add(savedVuln.getFingerprint())) {
                        switch (scanner) {
                            case "OWASP_ZAP" -> dastCount++;
                            case "API_SECURITY" -> apiSecCount++;
                            case "GITLEAKS" -> secretsCount++;
                            case "TRIVY" -> scaCount++;
                            default -> sastCount++;
                        }
                        graphItems.add(new GraphSyncItem(
                                savedVuln.getFingerprint(),
                                savedVuln.getSeverity(),
                                savedVuln.getTitle(),
                                savedVuln.getPackagePurl()));
                    }
                }
                redisStateService.setScanState(
                        String.valueOf(scan.getId()),
                        scanStatus,
                        runFailed ? 0 : 100,
                        scanner,
                        targetHost);
            }

            boolean allRunsFailed = !executedScanners.isEmpty() && failedScanners.size() == executedScanners.size();
            String scanOutcome = allRunsFailed ? "FAILED" : "COMPLETED";
            if (!fallbackScanners.isEmpty()) {
                summary.put("fallbackScanners", fallbackScanners);
            }
            if (!failedScanners.isEmpty()) {
                summary.put("failedScanners", failedScanners);
            }
            if (!evidenceWarnings.isEmpty()) {
                summary.put("evidenceWarnings", evidenceWarnings);
            }
            if (blackBoxMode) {
                summary.put("dastScannersExecuted", executedScanners);
                summary.put("dastFindings", dastCount);
                summary.put("apiSecurityFindings", apiSecCount);
                summary.put("dastStatus", scanOutcome);
                summary.put("dastExecutedAt", scanCompletedAt.toString());
            } else {
                summary.put("scannersExecuted", executedScanners);
                summary.put("sastFindings", sastCount);
                summary.put("scaFindings", scaCount);
                summary.put("secretsFindings", secretsCount);
                summary.put("totalDependencies", effectiveDeps);
                summary.put("securityStatus", scanOutcome);
                summary.put("securityExecutedAt", scanCompletedAt.toString());
            }

            assessment.setSummaryJson(summary);
            assessment.setStatus(scanOutcome);
            assessment.setCompletedAt(scanCompletedAt);
            AssessmentEntity savedAssessment = assessmentRepository.saveAndFlush(assessment);

            auditService.record(
                    actor,
                    actor.getUsername(),
                    blackBoxMode ? "DAST_SCAN_COMPLETED" : "SECURITY_SCAN_COMPLETED",
                    "ASSESSMENT",
                    savedAssessment.getAssessmentKey(),
                    "SUCCESS",
                    ipAddress,
                    Map.of(
                            "projectKey", project.getProjectKey(),
                            "scanners", executedScanners,
                            "totalFindings", totalFindings));

            return buildSecurityResult(
                    savedAssessment, sastCount, scaCount, secretsCount, dastCount, apiSecCount, effectiveDeps);
        }));

        redisStateService.setAssessmentState(
                snapshot.assessmentKey(),
                result.assessment().status(),
                snapshot.mode(),
                snapshot.categories().size(),
                snapshot.projectKey());

        syncGraphQuietly(snapshot, graphItems);
        return result;
    }

    @Transactional(readOnly = true)
    public SecurityScanResultResponse getAssessmentSecurityResults(
            String assessmentKey, SentinelUserPrincipal principal) {
        AssessmentEntity assessment = findAssessmentOrThrow(assessmentKey);
        tenantAccessService.requireProjectRead(assessment.getProject(), principal);
        Map<String, Object> summary = assessment.getSummaryJson();
        long sast = numberOrZero(summary.get("sastFindings"));
        long sca = numberOrZero(summary.get("scaFindings"));
        long secrets = numberOrZero(summary.get("secretsFindings"));
        long dast = numberOrZero(summary.get("dastFindings"));
        long apiSec = numberOrZero(summary.get("apiSecurityFindings"));
        int deps = (int) numberOrZero(summary.get("totalDependencies"));
        return buildSecurityResult(assessment, sast, sca, secrets, dast, apiSec, deps);
    }

    @Transactional(readOnly = true)
    public List<ScanSummary> listProjectScans(String projectKey, SentinelUserPrincipal principal) {
        ProjectEntity project = findProjectOrThrow(projectKey);
        tenantAccessService.requireProjectRead(project, principal);
        return scanRepository.findByProjectIdOrderByCreatedAtDesc(project.getId()).stream()
                .map(SecurityScanService::toScanSummary)
                .toList();
    }

    @Transactional(readOnly = true)
    public List<VulnerabilitySummary> listProjectVulnerabilities(
            String projectKey, SentinelUserPrincipal principal) {
        ProjectEntity project = findProjectOrThrow(projectKey);
        tenantAccessService.requireProjectRead(project, principal);
        return vulnerabilityRepository.findByProjectIdOrderByDetectedAtDesc(project.getId()).stream()
                .map(SecurityScanService::toVulnerabilitySummary)
                .toList();
    }

    @Transactional
    public VulnerabilitySummary updateVulnerabilityStatus(
            String projectKey,
            Long vulnerabilityId,
            UpdateVulnerabilityStatusRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        ProjectEntity project = findProjectOrThrow(projectKey);
        tenantAccessService.requireProjectWrite(project, principal);
        VulnerabilityEntity vuln = vulnerabilityRepository.findByIdAndProjectId(vulnerabilityId, project.getId())
                .orElseThrow(() -> new ResourceNotFoundException(
                        "Vulnerability " + vulnerabilityId + " not found in project " + project.getProjectKey()));

        String nextStatus = request.status().trim().toUpperCase(Locale.ROOT);
        vuln.setStatus(nextStatus);
        if (request.humanVerified() != null) {
            vuln.setHumanVerified(request.humanVerified());
        } else if (!"OPEN".equals(nextStatus)) {
            vuln.setHumanVerified(true);
        }
        VulnerabilityEntity saved = vulnerabilityRepository.saveAndFlush(vuln);

        UserEntity actor = userRepository.findById(principal.getUserId()).orElse(null);
        auditService.record(
                actor,
                principal.getUsername(),
                "VULNERABILITY_STATUS_UPDATED",
                "VULNERABILITY",
                String.valueOf(saved.getId()),
                "SUCCESS",
                ipAddress,
                Map.of("projectKey", project.getProjectKey(), "status", nextStatus));
        return toVulnerabilitySummary(saved);
    }

    @Transactional(readOnly = true)
    public ScannerRawEvidenceResponse getScanRawEvidence(Long scanId, SentinelUserPrincipal principal) {
        ScanEntity scan = scanRepository.findById(scanId)
                .orElseThrow(() -> new ResourceNotFoundException("Scan not found: " + scanId));
        tenantAccessService.requireProjectRead(scan.getProject(), principal);
        ScannerOutputDocument doc = scannerOutputRepository
                .findByScanIdAndScanner(scan.getId(), scan.getScannerName())
                .orElseThrow(() -> new ResourceNotFoundException(
                        "Raw MongoDB evidence not found for scan " + scanId));
        return new ScannerRawEvidenceResponse(
                doc.getScanId(),
                doc.getScanner(),
                doc.getSchemaVersion(),
                doc.getPayloadSha256(),
                doc.getCollectedAt(),
                doc.getRawPayload());
    }

    private void recordWorkerFailure(
            ScanPrepSnapshot snapshot,
            SentinelUserPrincipal principal,
            String ipAddress,
            boolean blackBoxMode,
            String errorMessage) {
        transactionTemplate.executeWithoutResult(status -> {
            AssessmentEntity assessment = assessmentRepository.findById(snapshot.assessmentId()).orElse(null);
            UserEntity actor = userRepository.findById(principal.getUserId()).orElse(null);
            if (assessment != null) {
                Map<String, Object> summary = new LinkedHashMap<>(assessment.getSummaryJson());
                summary.put(blackBoxMode ? "dastStatus" : "securityStatus", "FAILED");
                summary.put(
                        blackBoxMode ? "dastError" : "securityError",
                        truncate(nonBlank(errorMessage, "Security worker error"), 300));
                assessment.setSummaryJson(summary);
                assessment.setStatus("FAILED");
                assessment.setCompletedAt(Instant.now());
                assessmentRepository.saveAndFlush(assessment);
            }
            auditService.recordGuaranteed(
                    actor,
                    principal.getUsername(),
                    blackBoxMode ? "DAST_SCAN_FAILED" : "SECURITY_SCAN_FAILED",
                    "ASSESSMENT",
                    snapshot.assessmentKey(),
                    "FAILURE",
                    ipAddress,
                    Map.of("reason", truncate(nonBlank(errorMessage, "Worker error"), 240)));
        });
        redisStateService.setAssessmentState(
                snapshot.assessmentKey(),
                "FAILED",
                snapshot.mode(),
                snapshot.categories().size(),
                snapshot.projectKey());
    }

    private String persistMongoEvidence(
            ScanEntity scan,
            Long projectId,
            Long assetId,
            String targetHost,
            String profile,
            ScannerRunOutput run) {
        try {
            Map<String, Object> rawPayload = run.rawPayload();
            if (rawPayload == null) {
                log.warn("Skipped MongoDB evidence persistence for scan {} ({}): worker omitted raw_payload",
                        scan.getId(), scan.getScannerName());
                return null;
            }
            String sha256 = (run.payloadSha256() != null && SHA256_HEX.matcher(run.payloadSha256()).matches())
                    ? run.payloadSha256().toLowerCase(Locale.ROOT)
                    : sha256Hex(rawPayload.toString());

            ScannerOutputDocument doc = new ScannerOutputDocument();
            doc.setScanId(scan.getId());
            doc.setProjectId(projectId);
            doc.setAssetId(assetId);
            doc.setScanner(scan.getScannerName());
            doc.setSchemaVersion("1.0");
            doc.setRawPayload(rawPayload);
            doc.setPayloadSha256(sha256);
            ScannerOutputDocument saved = scannerOutputRepository.save(doc);

            ScanMetadataDocument meta = new ScanMetadataDocument();
            meta.setScanId(scan.getId());
            meta.setScanner(scan.getScannerName());
            meta.setTargetHost(nonBlank(targetHost, "repository"));
            meta.setProfile(profile);
            meta.setExitCode(run.exitCode());
            meta.setDurationMs(Math.max(0L, run.durationMs()));
            scanMetadataRepository.save(meta);
            return saved.getId();
        } catch (RuntimeException ex) {
            log.error("MongoDB evidence persistence failed for scan {} ({}): {}",
                    scan.getId(), scan.getScannerName(), ex.getMessage());
            return null;
        }
    }

    private VulnerabilityEntity upsertVulnerability(
            ProjectEntity project,
            AssetEntity asset,
            ScanEntity scan,
            String scanner,
            WorkerFinding finding) {
        String fp = truncate(nonBlank(finding.fingerprint(), scanner.toLowerCase(Locale.ROOT) + ":unknown"), 124);
        VulnerabilityEntity vuln = vulnerabilityRepository.findByAssetIdAndFingerprint(asset.getId(), fp)
                .orElseGet(() -> {
                    VulnerabilityEntity fresh = new VulnerabilityEntity();
                    fresh.setProject(project);
                    fresh.setAsset(asset);
                    fresh.setFingerprint(fp);
                    fresh.setStatus("OPEN");
                    return fresh;
                });

        String sev = normalizeSeverity(finding.severity());
        BigDecimal cvss = BigDecimal.valueOf(Math.max(0.0, Math.min(10.0, finding.cvssScore())))
                .setScale(1, RoundingMode.HALF_UP);

        vuln.setScan(scan);
        vuln.setScannerName(scanner);
        vuln.setRuleId(finding.ruleId() != null ? truncate(finding.ruleId(), 128) : null);
        vuln.setTitle(truncate(nonBlank(finding.title(), "Security issue"), 195));
        vuln.setDescription(nonBlank(finding.description(), vuln.getTitle()));
        vuln.setCweId(finding.cweId() != null ? truncate(finding.cweId(), 32) : null);
        vuln.setOwaspCategory(finding.owaspCategory() != null ? truncate(finding.owaspCategory(), 64) : null);
        vuln.setSeverity(sev);
        vuln.setCvssScore(cvss);
        vuln.setFilePath(finding.filePath() != null ? truncate(finding.filePath(), 512) : null);
        vuln.setLineNumber(finding.lineNumber());
        vuln.setPackagePurl(finding.packagePurl() != null ? truncate(finding.packagePurl(), 255) : null);
        vuln.setFixedVersion(finding.fixedVersion() != null ? truncate(finding.fixedVersion(), 64) : null);
        vuln.setCodeSnippet(finding.codeSnippet());
        vuln.setEndpointUrl(finding.endpointUrl() != null ? truncate(finding.endpointUrl(), 512) : null);
        vuln.setHttpMethod(finding.httpMethod() != null ? truncate(finding.httpMethod(), 16) : null);
        vuln.setEvidence(finding.evidence());
        vuln.setRemediation(finding.remediation());
        vuln.setReachabilityStatus(finding.reachabilityStatus() != null
                ? truncate(finding.reachabilityStatus(), 48)
                : null);
        vuln.setEpssScore(finding.epssScore() != null
                ? BigDecimal.valueOf(Math.max(0.0, Math.min(1.0, finding.epssScore())))
                        .setScale(3, RoundingMode.HALF_UP)
                : null);
        vuln.setInCisaKev(Boolean.TRUE.equals(finding.inCisaKev()));
        vuln.setAspmRiskScore(finding.aspmRiskScore() != null
                ? BigDecimal.valueOf(Math.max(0.0, Math.min(100.0, finding.aspmRiskScore())))
                        .setScale(1, RoundingMode.HALF_UP)
                : null);
        vuln.setAspmPriorityTier(finding.aspmPriorityTier() != null
                ? truncate(finding.aspmPriorityTier(), 32)
                : null);
        if ("RESOLVED".equals(vuln.getStatus())) {
            vuln.setStatus("OPEN");
        }
        return vulnerabilityRepository.saveAndFlush(vuln);
    }

    private void syncGraphQuietly(ScanPrepSnapshot snapshot, List<GraphSyncItem> items) {
        try {
            String assetKey = "ASSET-" + snapshot.assetId();
            assetGraphService.upsertApplicationAndAsset(
                    snapshot.projectKey(), snapshot.projectName(), assetKey, snapshot.baseUrlOrHost(), true);
            for (GraphSyncItem item : items) {
                assetGraphService.linkAssetVulnerability(assetKey, item.fingerprint(), item.severity(), item.title());
                if (item.packagePurl() != null && !item.packagePurl().isBlank()) {
                    assetGraphService.linkDependencyVulnerability(
                            snapshot.projectKey(), item.packagePurl(), item.packagePurl(), item.fingerprint());
                }
            }
        } catch (RuntimeException ex) {
            log.debug("Neo4j vulnerability sync skipped for {}: {}", snapshot.projectKey(), ex.getMessage());
        }
    }

    private SecurityScanResultResponse buildSecurityResult(
            AssessmentEntity assessment,
            long sastCount,
            long scaCount,
            long secretsCount,
            long dastCount,
            long apiSecurityCount,
            int totalDependencies) {
        List<ScanEntity> scanEntities = scanRepository.findByAssessmentIdOrderByCreatedAtDesc(assessment.getId());
        Set<Long> scanIds = scanEntities.stream().map(ScanEntity::getId).collect(java.util.stream.Collectors.toSet());
        List<ScanSummary> scans = scanEntities.stream()
                .map(SecurityScanService::toScanSummary)
                .toList();

        List<VulnerabilitySummary> vulns = vulnerabilityRepository
                .findByProjectIdOrderByDetectedAtDesc(assessment.getProject().getId())
                .stream()
                .filter(v -> v.getScan() != null && scanIds.contains(v.getScan().getId()))
                .map(SecurityScanService::toVulnerabilitySummary)
                .toList();

        return new SecurityScanResultResponse(
                AssessmentService.toSummary(assessment),
                scans,
                vulns,
                sastCount,
                scaCount,
                secretsCount,
                dastCount,
                apiSecurityCount,
                totalDependencies);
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

    private static ScanSummary toScanSummary(ScanEntity scan) {
        return new ScanSummary(
                scan.getId(),
                scan.getProject().getProjectKey(),
                scan.getAsset().getId(),
                scan.getAsset().getName(),
                scan.getAssessment() != null ? scan.getAssessment().getAssessmentKey() : null,
                scan.getScanType(),
                scan.getScannerName(),
                scan.getProfile(),
                scan.getStatus(),
                scan.getRawEvidenceDocId(),
                scan.getTriggeredBy() != null ? scan.getTriggeredBy().getUsername() : null,
                scan.getStartedAt(),
                scan.getCompletedAt(),
                scan.getCreatedAt());
    }

    private static VulnerabilitySummary toVulnerabilitySummary(VulnerabilityEntity v) {
        return new VulnerabilitySummary(
                v.getId(),
                v.getProject().getProjectKey(),
                v.getAsset().getId(),
                v.getScan() != null ? v.getScan().getId() : null,
                v.getScan() != null && v.getScan().getAssessment() != null
                        ? v.getScan().getAssessment().getAssessmentKey()
                        : null,
                v.getFingerprint(),
                v.getScannerName(),
                v.getRuleId(),
                v.getTitle(),
                v.getDescription(),
                v.getCweId(),
                v.getOwaspCategory(),
                v.getSeverity(),
                v.getCvssScore(),
                v.getStatus(),
                v.getFilePath(),
                v.getLineNumber(),
                v.getPackagePurl(),
                v.getFixedVersion(),
                v.getCodeSnippet(),
                v.getEndpointUrl(),
                v.getHttpMethod(),
                v.getEvidence(),
                v.getRemediation(),
                v.isHumanVerified(),
                v.getDetectedAt(),
                v.getUpdatedAt(),
                v.getReachabilityStatus(),
                v.getEpssScore(),
                v.isInCisaKev(),
                v.getAspmRiskScore(),
                v.getAspmPriorityTier());
    }

    private static String normalizeScanner(String scanner) {
        if (scanner == null) {
            return "SEMGREP";
        }
        String norm = scanner.trim().toUpperCase(Locale.ROOT);
        return switch (norm) {
            case "TRIVY", "GITLEAKS", "SEMGREP", "OWASP_ZAP", "API_SECURITY",
                    "AI_LLM_SECURITY", "NMAP", "REST_ASSURED" -> norm;
            default -> "SEMGREP";
        };
    }

    private static String resolveScanType(String scanner) {
        return switch (scanner) {
            case "OWASP_ZAP" -> "VULNERABILITY";
            case "API_SECURITY" -> "API_SECURITY";
            case "AI_LLM_SECURITY" -> "AI_LLM_SECURITY";
            case "TRIVY" -> "SCA";
            default -> "SAST";
        };
    }

    private static String normalizeProfile(String profile) {
        return (profile != null && !profile.isBlank())
                ? profile.trim().toUpperCase(Locale.ROOT)
                : "SAFE";
    }

    private static String normalizeSeverity(String severity) {
        if (severity == null) {
            return "MEDIUM";
        }
        String norm = severity.trim().toUpperCase(Locale.ROOT);
        return ALLOWED_SEVERITIES.contains(norm) ? norm : "MEDIUM";
    }

    private static String nonBlank(String value, String fallback) {
        return (value != null && !value.isBlank()) ? value.trim() : fallback;
    }

    private static long numberOrZero(Object value) {
        return value instanceof Number n ? n.longValue() : 0L;
    }

    private static String truncate(String value, int maxLen) {
        return value.length() <= maxLen ? value : value.substring(0, maxLen);
    }

    private static String sha256Hex(String input) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    private record ScanPrepSnapshot(
            Long assessmentId,
            String assessmentKey,
            Long projectId,
            String projectKey,
            String projectName,
            Long assetId,
            String baseUrlOrHost,
            String repositoryUrl,
            List<String> authorizedTargets,
            List<String> apiEndpoints,
            List<String> categories,
            String mode) {
    }

    private record GraphSyncItem(
            String fingerprint,
            String severity,
            String title,
            String packagePurl) {
    }
}
