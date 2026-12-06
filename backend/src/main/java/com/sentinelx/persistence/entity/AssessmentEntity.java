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
import jakarta.persistence.Version;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/**
 * Unified QA and cybersecurity assessment run orchestrating Black-box, White-box, and Retest flows.
 */
@Entity
@Table(name = "assessments")
public class AssessmentEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "organization_id")
    private OrganizationEntity organization;

    @NotNull
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private ProjectEntity project;

    @NotNull
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "asset_id", nullable = false)
    private AssetEntity asset;

    @NotBlank
    @Size(max = 48)
    @Column(name = "assessment_key", nullable = false, unique = true, length = 48)
    private String assessmentKey;

    @NotBlank
    @Size(max = 24)
    @Column(name = "mode", nullable = false, length = 24)
    private String mode;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "categories_json", nullable = false, columnDefinition = "jsonb")
    private List<String> categoriesJson = new ArrayList<>();

    @NotBlank
    @Size(max = 32)
    @Column(name = "status", nullable = false, length = 32)
    private String status = "QUEUED";

    @NotBlank
    @Size(max = 32)
    @Column(name = "trigger_source", nullable = false, length = 32)
    private String triggerSource = "DASHBOARD";

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "parent_assessment_id")
    private AssessmentEntity parentAssessment;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "triggered_by")
    private UserEntity triggeredBy;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "created_by_key_id")
    private ApiKeyEntity createdByKey;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "summary_json", nullable = false, columnDefinition = "jsonb")
    private Map<String, Object> summaryJson = new HashMap<>();

    @Column(name = "started_at")
    private Instant startedAt;

    @Column(name = "completed_at")
    private Instant completedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Version
    @Column(name = "version", nullable = false)
    private Long version = 0L;

    public Long getVersion() {
        return version;
    }

    public Long getId() {
        return id;
    }

    public OrganizationEntity getOrganization() {
        return organization;
    }

    public void setOrganization(OrganizationEntity organization) {
        this.organization = organization;
    }

    public ProjectEntity getProject() {
        return project;
    }

    public void setProject(ProjectEntity project) {
        this.project = project;
    }

    public AssetEntity getAsset() {
        return asset;
    }

    public void setAsset(AssetEntity asset) {
        this.asset = asset;
    }

    public String getAssessmentKey() {
        return assessmentKey;
    }

    public void setAssessmentKey(String assessmentKey) {
        this.assessmentKey = assessmentKey;
    }

    public String getMode() {
        return mode;
    }

    public void setMode(String mode) {
        this.mode = mode;
    }

    public List<String> getCategoriesJson() {
        return categoriesJson;
    }

    public void setCategoriesJson(List<String> categoriesJson) {
        this.categoriesJson = categoriesJson != null ? categoriesJson : new ArrayList<>();
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public String getTriggerSource() {
        return triggerSource;
    }

    public void setTriggerSource(String triggerSource) {
        this.triggerSource = triggerSource;
    }

    public AssessmentEntity getParentAssessment() {
        return parentAssessment;
    }

    public void setParentAssessment(AssessmentEntity parentAssessment) {
        this.parentAssessment = parentAssessment;
    }

    public UserEntity getTriggeredBy() {
        return triggeredBy;
    }

    public void setTriggeredBy(UserEntity triggeredBy) {
        this.triggeredBy = triggeredBy;
    }

    public ApiKeyEntity getCreatedByKey() {
        return createdByKey;
    }

    public void setCreatedByKey(ApiKeyEntity createdByKey) {
        this.createdByKey = createdByKey;
    }

    public Map<String, Object> getSummaryJson() {
        return summaryJson;
    }

    public void setSummaryJson(Map<String, Object> summaryJson) {
        this.summaryJson = summaryJson != null ? summaryJson : new HashMap<>();
    }

    public Instant getStartedAt() {
        return startedAt;
    }

    public void setStartedAt(Instant startedAt) {
        this.startedAt = startedAt;
    }

    public Instant getCompletedAt() {
        return completedAt;
    }

    public void setCompletedAt(Instant completedAt) {
        this.completedAt = completedAt;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
