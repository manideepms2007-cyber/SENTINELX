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
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;

/**
 * Historical execution outcome for an automated QA test case.
 */
@Entity
@Table(name = "test_executions")
public class TestExecutionEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @NotNull
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "test_case_id", nullable = false)
    private TestCaseEntity testCase;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "asset_id")
    private AssetEntity asset;

    @NotBlank
    @Size(max = 64)
    @Column(name = "execution_batch_id", nullable = false, length = 64)
    private String executionBatchId;

    @NotBlank
    @Size(max = 16)
    @Column(name = "status", nullable = false, length = 16)
    private String status;

    @Min(0)
    @Column(name = "duration_ms", nullable = false)
    private long durationMs;

    @Size(max = 64)
    @Column(name = "browser_or_client", length = 64)
    private String browserOrClient;

    @Column(name = "failure_reason", columnDefinition = "text")
    private String failureReason;

    @Size(max = 255)
    @Column(name = "screenshot_path", length = 255)
    private String screenshotPath;

    @Size(max = 512)
    @Column(name = "trace_path", length = 512)
    private String tracePath;

    @Size(max = 32)
    @Column(name = "failure_category", length = 32)
    private String failureCategory;

    @Column(name = "healed_locator_count", nullable = false)
    private int healedLocatorCount;

    @Column(name = "healing_summary", columnDefinition = "text")
    private String healingSummary;

    @Size(max = 64)
    @Column(name = "dom_digest", length = 64)
    private String domDigest;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "executed_by")
    private UserEntity executedBy;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "assessment_id")
    private AssessmentEntity assessment;

    @Column(name = "executed_at", nullable = false, updatable = false)
    private Instant executedAt = Instant.now();

    public Long getId() {
        return id;
    }

    public TestCaseEntity getTestCase() {
        return testCase;
    }

    public void setTestCase(TestCaseEntity testCase) {
        this.testCase = testCase;
    }

    public AssetEntity getAsset() {
        return asset;
    }

    public void setAsset(AssetEntity asset) {
        this.asset = asset;
    }

    public String getExecutionBatchId() {
        return executionBatchId;
    }

    public void setExecutionBatchId(String executionBatchId) {
        this.executionBatchId = executionBatchId;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public long getDurationMs() {
        return durationMs;
    }

    public void setDurationMs(long durationMs) {
        this.durationMs = durationMs;
    }

    public String getBrowserOrClient() {
        return browserOrClient;
    }

    public void setBrowserOrClient(String browserOrClient) {
        this.browserOrClient = browserOrClient;
    }

    public String getFailureReason() {
        return failureReason;
    }

    public void setFailureReason(String failureReason) {
        this.failureReason = failureReason;
    }

    public String getScreenshotPath() {
        return screenshotPath;
    }

    public void setScreenshotPath(String screenshotPath) {
        this.screenshotPath = screenshotPath;
    }

    public String getTracePath() {
        return tracePath;
    }

    public void setTracePath(String tracePath) {
        this.tracePath = tracePath;
    }

    public UserEntity getExecutedBy() {
        return executedBy;
    }

    public void setExecutedBy(UserEntity executedBy) {
        this.executedBy = executedBy;
    }

    public AssessmentEntity getAssessment() {
        return assessment;
    }

    public void setAssessment(AssessmentEntity assessment) {
        this.assessment = assessment;
    }

    public Instant getExecutedAt() {
        return executedAt;
    }

    public String getFailureCategory() {
        return failureCategory;
    }

    public void setFailureCategory(String failureCategory) {
        this.failureCategory = failureCategory;
    }

    public int getHealedLocatorCount() {
        return healedLocatorCount;
    }

    public void setHealedLocatorCount(int healedLocatorCount) {
        this.healedLocatorCount = healedLocatorCount;
    }

    public String getHealingSummary() {
        return healingSummary;
    }

    public void setHealingSummary(String healingSummary) {
        this.healingSummary = healingSummary;
    }

    public String getDomDigest() {
        return domDigest;
    }

    public void setDomDigest(String domDigest) {
        this.domDigest = domDigest;
    }
}

