package com.sentinelx.orchestration;

import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.authentication.TenantAccessService;
import com.sentinelx.common.ResourceNotFoundException;
import com.sentinelx.orchestration.dto.ExecutionJobDtos.QaEvidenceArtifactSummary;
import com.sentinelx.persistence.entity.AssessmentEntity;
import com.sentinelx.persistence.entity.ExecutionJobEntity;
import com.sentinelx.persistence.entity.QaEvidenceArtifactEntity;
import com.sentinelx.persistence.entity.TestExecutionEntity;
import com.sentinelx.persistence.repository.AssessmentRepository;
import com.sentinelx.persistence.repository.QaEvidenceArtifactRepository;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Indexes, stores, and serves multi-format QA execution evidence artifacts safely per assessment.
 */
@Service
public class EvidenceCollectorService {

    private static final Pattern SAFE_ARTIFACT_NAME = Pattern.compile("^[A-Za-z0-9._-]{1,200}$");

    private final AssessmentRepository assessmentRepository;
    private final QaEvidenceArtifactRepository artifactRepository;
    private final TenantAccessService tenantAccessService;
    private final Path artifactRootDir;

    public EvidenceCollectorService(
            AssessmentRepository assessmentRepository,
            QaEvidenceArtifactRepository artifactRepository,
            TenantAccessService tenantAccessService,
            QaProbeExecutor qaProbeExecutor) {
        this.assessmentRepository = assessmentRepository;
        this.artifactRepository = artifactRepository;
        this.tenantAccessService = tenantAccessService;
        this.artifactRootDir = qaProbeExecutor.getScreenshotRootDir();
    }

    /**
     * Persists a local filesystem evidence artifact record if it safely lives under the assessment root.
     */
    @Transactional
    public QaEvidenceArtifactEntity recordLocalFileArtifact(
            AssessmentEntity assessment,
            ExecutionJobEntity executionJob,
            TestExecutionEntity testExecution,
            String artifactType,
            String fileName,
            String contentType,
            String rawLocalPath) {
        if (fileName == null || !SAFE_ARTIFACT_NAME.matcher(fileName).matches()) {
            return null;
        }
        Path baseDir = artifactRootDir.resolve(assessment.getAssessmentKey()).normalize();
        Path resolved = rawLocalPath != null && !rawLocalPath.isBlank()
                ? Path.of(rawLocalPath).toAbsolutePath().normalize()
                : baseDir.resolve(fileName).normalize();
        if (!resolved.startsWith(artifactRootDir) || !Files.isRegularFile(resolved)) {
            return null;
        }
        try {
            byte[] bytes = Files.readAllBytes(resolved);
            QaEvidenceArtifactEntity entity = new QaEvidenceArtifactEntity();
            entity.setProject(assessment.getProject());
            entity.setAssessment(assessment);
            entity.setExecutionJob(executionJob);
            entity.setTestExecution(testExecution);
            entity.setArtifactType(normalizeType(artifactType));
            entity.setFileName(resolved.getFileName().toString());
            entity.setContentType(contentType == null || contentType.isBlank()
                    ? "application/octet-stream"
                    : contentType);
            entity.setByteSize(bytes.length);
            entity.setSha256Digest(sha256Hex(bytes));
            entity.setStorageBackend("LOCAL_FS");
            entity.setRelativePath(artifactRootDir.relativize(resolved).toString().replace('\\', '/'));
            return artifactRepository.saveAndFlush(entity);
        } catch (IOException ex) {
            return null;
        }
    }

    /**
     * Persists an inline text/JSON evidence artifact (such as OpenAPI reports or self-hosted agent logs).
     */
    @Transactional
    public QaEvidenceArtifactEntity recordInlineArtifact(
            AssessmentEntity assessment,
            ExecutionJobEntity executionJob,
            TestExecutionEntity testExecution,
            String artifactType,
            String fileName,
            String contentType,
            String inlineText) {
        if (inlineText == null || fileName == null || !SAFE_ARTIFACT_NAME.matcher(fileName).matches()) {
            return null;
        }
        byte[] bytes = inlineText.getBytes(StandardCharsets.UTF_8);
        QaEvidenceArtifactEntity entity = new QaEvidenceArtifactEntity();
        entity.setProject(assessment.getProject());
        entity.setAssessment(assessment);
        entity.setExecutionJob(executionJob);
        entity.setTestExecution(testExecution);
        entity.setArtifactType(normalizeType(artifactType));
        entity.setFileName(fileName);
        entity.setContentType(contentType == null || contentType.isBlank() ? "application/json" : contentType);
        entity.setByteSize(bytes.length);
        entity.setSha256Digest(sha256Hex(bytes));
        entity.setStorageBackend("POSTGRES_INLINE");
        entity.setInlineText(inlineText);
        return artifactRepository.saveAndFlush(entity);
    }

    @Transactional(readOnly = true)
    public List<QaEvidenceArtifactSummary> listArtifacts(
            String assessmentKey, SentinelUserPrincipal principal) {
        AssessmentEntity assessment = findAssessmentOrThrow(assessmentKey);
        tenantAccessService.requireProjectRead(assessment.getProject(), principal);
        return artifactRepository.findByAssessmentIdOrderByCreatedAtDesc(assessment.getId()).stream()
                .map(entity -> toSummary(entity, assessment.getAssessmentKey()))
                .toList();
    }

    @Transactional(readOnly = true)
    public List<QaEvidenceArtifactSummary> listArtifactsForAssessment(AssessmentEntity assessment) {
        return artifactRepository.findByAssessmentIdOrderByCreatedAtDesc(assessment.getId()).stream()
                .map(entity -> toSummary(entity, assessment.getAssessmentKey()))
                .toList();
    }

    @Transactional(readOnly = true)
    public LoadedArtifact loadArtifactBytes(
            String assessmentKey, Long artifactId, SentinelUserPrincipal principal) {
        AssessmentEntity assessment = findAssessmentOrThrow(assessmentKey);
        tenantAccessService.requireProjectRead(assessment.getProject(), principal);
        QaEvidenceArtifactEntity artifact = artifactRepository.findById(artifactId)
                .orElseThrow(() -> new ResourceNotFoundException("Evidence artifact not found: " + artifactId));
        if (!artifact.getAssessment().getId().equals(assessment.getId())) {
            throw new ResourceNotFoundException(
                    "Evidence artifact " + artifactId + " does not belong to assessment " + assessmentKey);
        }
        if ("POSTGRES_INLINE".equalsIgnoreCase(artifact.getStorageBackend())) {
            String text = artifact.getInlineText() == null ? "" : artifact.getInlineText();
            return new LoadedArtifact(
                    text.getBytes(StandardCharsets.UTF_8),
                    artifact.getContentType(),
                    artifact.getFileName());
        }
        if (artifact.getRelativePath() == null || artifact.getRelativePath().isBlank()) {
            throw new ResourceNotFoundException("Artifact location missing for " + artifactId);
        }
        Path resolved = artifactRootDir.resolve(artifact.getRelativePath()).normalize();
        if (!resolved.startsWith(artifactRootDir) || !Files.isRegularFile(resolved)) {
            throw new ResourceNotFoundException("Evidence file not found on storage: " + artifact.getFileName());
        }
        try {
            return new LoadedArtifact(
                    Files.readAllBytes(resolved),
                    artifact.getContentType(),
                    artifact.getFileName());
        } catch (IOException ex) {
            throw new ResourceNotFoundException("Unable to read evidence artifact: " + artifact.getFileName());
        }
    }

    public static QaEvidenceArtifactSummary toSummary(
            QaEvidenceArtifactEntity entity, String assessmentKey) {
        String downloadUrl = "/api/v1/assessments/" + assessmentKey
                + "/artifacts/" + entity.getId() + "/download";
        return new QaEvidenceArtifactSummary(
                entity.getId(),
                entity.getArtifactType(),
                entity.getFileName(),
                entity.getContentType(),
                entity.getByteSize(),
                entity.getSha256Digest(),
                entity.getStorageBackend(),
                downloadUrl,
                entity.getCreatedAt());
    }

    private AssessmentEntity findAssessmentOrThrow(String assessmentKey) {
        String key = assessmentKey.trim().toUpperCase(Locale.ROOT);
        return assessmentRepository.findByAssessmentKey(key)
                .orElseThrow(() -> new ResourceNotFoundException("Assessment not found: " + key));
    }

    private static String normalizeType(String raw) {
        return raw == null || raw.isBlank() ? "EXECUTION_LOG_TXT" : raw.trim().toUpperCase(Locale.ROOT);
    }

    private static String sha256Hex(byte[] bytes) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException ex) {
            return null;
        }
    }

    public record LoadedArtifact(byte[] bytes, String contentType, String fileName) {
    }
}
