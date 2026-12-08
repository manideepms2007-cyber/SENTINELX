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
import java.math.BigDecimal;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/**
 * Persisted multi-signal evidence-grounded AI Root-Cause Analysis audit report.
 */
@Entity
@Table(name = "ai_rca_reports")
public class AiRcaReportEntity {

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
    @Size(max = 40)
    @Column(name = "primary_category", nullable = false, length = 40)
    private String primaryCategory;

    @NotNull
    @Column(name = "faithfulness_score", nullable = false, precision = 4, scale = 3)
    private BigDecimal faithfulnessScore = BigDecimal.ONE;

    @Column(name = "observed_facts_count", nullable = false)
    private int observedFactsCount;

    @Column(name = "inferred_count", nullable = false)
    private int inferredCount;

    @Column(name = "hypotheses_count", nullable = false)
    private int hypothesesCount;

    @NotBlank
    @Column(name = "executive_summary", nullable = false, columnDefinition = "text")
    private String executiveSummary;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "payload_json", nullable = false, columnDefinition = "jsonb")
    private Map<String, Object> payloadJson = new HashMap<>();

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

    public String getPrimaryCategory() {
        return primaryCategory;
    }

    public void setPrimaryCategory(String primaryCategory) {
        this.primaryCategory = primaryCategory;
    }

    public BigDecimal getFaithfulnessScore() {
        return faithfulnessScore;
    }

    public void setFaithfulnessScore(BigDecimal faithfulnessScore) {
        this.faithfulnessScore = faithfulnessScore;
    }

    public int getObservedFactsCount() {
        return observedFactsCount;
    }

    public void setObservedFactsCount(int observedFactsCount) {
        this.observedFactsCount = observedFactsCount;
    }

    public int getInferredCount() {
        return inferredCount;
    }

    public void setInferredCount(int inferredCount) {
        this.inferredCount = inferredCount;
    }

    public int getHypothesesCount() {
        return hypothesesCount;
    }

    public void setHypothesesCount(int hypothesesCount) {
        this.hypothesesCount = hypothesesCount;
    }

    public String getExecutiveSummary() {
        return executiveSummary;
    }

    public void setExecutiveSummary(String executiveSummary) {
        this.executiveSummary = executiveSummary;
    }

    public Map<String, Object> getPayloadJson() {
        return payloadJson;
    }

    public void setPayloadJson(Map<String, Object> payloadJson) {
        this.payloadJson = payloadJson;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
