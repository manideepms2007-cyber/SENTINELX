package com.sentinelx.persistence.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;

/**
 * Collected QA execution evidence artifact (screenshots, traces, HAR logs, console logs, OpenAPI reports).
 */
@Entity
@Table(name = "qa_evidence_artifacts")
public class QaEvidenceArtifactEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @NotNull
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private ProjectEntity project;

    @NotNull
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "assessment_id", nullable = false)
    private AssessmentEntity assessment;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "execution_job_id")
    private ExecutionJobEntity executionJob;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "test_execution_id")
    private TestExecutionEntity testExecution;

    @NotBlank
    @Size(max = 48)
    @Column(name = "artifact_type", nullable = false, length = 48)
    private String artifactType;

    @NotBlank
    @Size(max = 255)
    @Column(name = "file_name", nullable = false, length = 255)
    private String fileName;

    @NotBlank
    @Size(max = 120)
    @Column(name = "content_type", nullable = false, length = 120)
    private String contentType;

    @Column(name = "byte_size", nullable = false)
    private long byteSize;

    @Size(max = 64)
    @Column(name = "sha256_digest", length = 64)
    private String sha256Digest;

    @NotBlank
    @Size(max = 24)
    @Column(name = "storage_backend", nullable = false, length = 24)
    private String storageBackend = "LOCAL_FS";

    @Size(max = 512)
    @Column(name = "relative_path", length = 512)
    private String relativePath;

    @Column(name = "inline_text", columnDefinition = "text")
    private String inlineText;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    public Long getId() {
        return id;
    }

    public ProjectEntity getProject() {
        return project;
    }

    public void setProject(ProjectEntity project) {
        this.project = project;
    }

    public AssessmentEntity getAssessment() {
        return assessment;
    }

    public void setAssessment(AssessmentEntity assessment) {
        this.assessment = assessment;
    }

    public ExecutionJobEntity getExecutionJob() {
        return executionJob;
    }

    public void setExecutionJob(ExecutionJobEntity executionJob) {
        this.executionJob = executionJob;
    }

    public TestExecutionEntity getTestExecution() {
        return testExecution;
    }

    public void setTestExecution(TestExecutionEntity testExecution) {
        this.testExecution = testExecution;
    }

    public String getArtifactType() {
        return artifactType;
    }

    public void setArtifactType(String artifactType) {
        this.artifactType = artifactType;
    }

    public String getFileName() {
        return fileName;
    }

    public void setFileName(String fileName) {
        this.fileName = fileName;
    }

    public String getContentType() {
        return contentType;
    }

    public void setContentType(String contentType) {
        this.contentType = contentType;
    }

    public long getByteSize() {
        return byteSize;
    }

    public void setByteSize(long byteSize) {
        this.byteSize = byteSize;
    }

    public String getSha256Digest() {
        return sha256Digest;
    }

    public void setSha256Digest(String sha256Digest) {
        this.sha256Digest = sha256Digest;
    }

    public String getStorageBackend() {
        return storageBackend;
    }

    public void setStorageBackend(String storageBackend) {
        this.storageBackend = storageBackend;
    }

    public String getRelativePath() {
        return relativePath;
    }

    public void setRelativePath(String relativePath) {
        this.relativePath = relativePath;
    }

    public String getInlineText() {
        return inlineText;
    }

    public void setInlineText(String inlineText) {
        this.inlineText = inlineText;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
