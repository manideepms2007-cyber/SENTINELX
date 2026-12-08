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
 * Human-reviewed AI-synthesized QA test case specification awaiting approval or promotion.
 */
@Entity
@Table(name = "ai_generated_test_specs")
public class AiGeneratedTestSpecEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @NotNull
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private ProjectEntity project;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "created_by")
    private UserEntity createdBy;

    @NotBlank
    @Size(max = 48)
    @Column(name = "spec_key", nullable = false, length = 48)
    private String specKey;

    @NotBlank
    @Size(max = 24)
    @Column(name = "suite_type", nullable = false, length = 24)
    private String suiteType;

    @NotBlank
    @Size(max = 255)
    @Column(name = "title", nullable = false, length = 255)
    private String title;

    @Size(max = 512)
    @Column(name = "target_url", length = 512)
    private String targetUrl;

    @NotBlank
    @Size(max = 8)
    @Column(name = "priority", nullable = false, length = 8)
    private String priority = "P1";

    @NotBlank
    @Size(max = 32)
    @Column(name = "framework", nullable = false, length = 32)
    private String framework;

    @NotBlank
    @Size(max = 24)
    @Column(name = "evidence_level", nullable = false, length = 24)
    private String evidenceLevel;

    @NotBlank
    @Column(name = "rationale", nullable = false, columnDefinition = "text")
    private String rationale;

    @NotBlank
    @Column(name = "code_preview", nullable = false, columnDefinition = "text")
    private String codePreview;

    @NotBlank
    @Size(max = 64)
    @Column(name = "dedup_fingerprint", nullable = false, length = 64)
    private String dedupFingerprint;

    @NotBlank
    @Size(max = 24)
    @Column(name = "review_status", nullable = false, length = 24)
    private String reviewStatus = "PENDING_REVIEW";

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "reviewed_by")
    private UserEntity reviewedBy;

    @Column(name = "reviewed_at")
    private Instant reviewedAt;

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

    public UserEntity getCreatedBy() {
        return createdBy;
    }

    public void setCreatedBy(UserEntity createdBy) {
        this.createdBy = createdBy;
    }

    public String getSpecKey() {
        return specKey;
    }

    public void setSpecKey(String specKey) {
        this.specKey = specKey;
    }

    public String getSuiteType() {
        return suiteType;
    }

    public void setSuiteType(String suiteType) {
        this.suiteType = suiteType;
    }

    public String getTitle() {
        return title;
    }

    public void setTitle(String title) {
        this.title = title;
    }

    public String getTargetUrl() {
        return targetUrl;
    }

    public void setTargetUrl(String targetUrl) {
        this.targetUrl = targetUrl;
    }

    public String getPriority() {
        return priority;
    }

    public void setPriority(String priority) {
        this.priority = priority;
    }

    public String getFramework() {
        return framework;
    }

    public void setFramework(String framework) {
        this.framework = framework;
    }

    public String getEvidenceLevel() {
        return evidenceLevel;
    }

    public void setEvidenceLevel(String evidenceLevel) {
        this.evidenceLevel = evidenceLevel;
    }

    public String getRationale() {
        return rationale;
    }

    public void setRationale(String rationale) {
        this.rationale = rationale;
    }

    public String getCodePreview() {
        return codePreview;
    }

    public void setCodePreview(String codePreview) {
        this.codePreview = codePreview;
    }

    public String getDedupFingerprint() {
        return dedupFingerprint;
    }

    public void setDedupFingerprint(String dedupFingerprint) {
        this.dedupFingerprint = dedupFingerprint;
    }

    public String getReviewStatus() {
        return reviewStatus;
    }

    public void setReviewStatus(String reviewStatus) {
        this.reviewStatus = reviewStatus;
    }

    public UserEntity getReviewedBy() {
        return reviewedBy;
    }

    public void setReviewedBy(UserEntity reviewedBy) {
        this.reviewedBy = reviewedBy;
    }

    public Instant getReviewedAt() {
        return reviewedAt;
    }

    public void setReviewedAt(Instant reviewedAt) {
        this.reviewedAt = reviewedAt;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
