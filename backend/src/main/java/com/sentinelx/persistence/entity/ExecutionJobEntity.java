package com.sentinelx.persistence.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/**
 * Persisted asynchronous/sandboxed execution job with bounded retries, quotas, and agent leases.
 */
@Entity
@Table(name = "execution_jobs")
public class ExecutionJobEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @NotBlank
    @Size(max = 64)
    @Column(name = "job_key", nullable = false, unique = true, length = 64)
    private String jobKey;

    @NotNull
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "organization_id", nullable = false)
    private OrganizationEntity organization;

    @NotNull
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private ProjectEntity project;

    @NotNull
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "assessment_id", nullable = false)
    private AssessmentEntity assessment;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "assigned_agent_id")
    private RunnerAgentEntity assignedAgent;

    @NotBlank
    @Size(max = 48)
    @Column(name = "job_type", nullable = false, length = 48)
    private String jobType;

    @NotBlank
    @Size(max = 32)
    @Column(name = "execution_target", nullable = false, length = 32)
    private String executionTarget = "CONTROL_PLANE_SANDBOX";

    @NotBlank
    @Size(max = 24)
    @Column(name = "status", nullable = false, length = 24)
    private String status = "QUEUED";

    @NotBlank
    @Size(max = 16)
    @Column(name = "priority", nullable = false, length = 16)
    private String priority = "NORMAL";

    @Column(name = "attempt_count", nullable = false)
    private int attemptCount = 0;

    @Column(name = "max_retries", nullable = false)
    private int maxRetries = 1;

    @Column(name = "timeout_seconds", nullable = false)
    private int timeoutSeconds = 120;

    @Size(max = 128)
    @Column(name = "lease_token_hash", length = 128)
    private String leaseTokenHash;

    @Column(name = "lease_expires_at")
    private Instant leaseExpiresAt;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "sandbox_policy_json", nullable = false, columnDefinition = "jsonb")
    private Map<String, Object> sandboxPolicyJson = new HashMap<>();

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "request_payload_json", nullable = false, columnDefinition = "jsonb")
    private Map<String, Object> requestPayloadJson = new HashMap<>();

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "result_summary_json", nullable = false, columnDefinition = "jsonb")
    private Map<String, Object> resultSummaryJson = new HashMap<>();

    @Column(name = "failure_reason", columnDefinition = "text")
    private String failureReason;

    @Size(max = 120)
    @Column(name = "created_by_username", length = 120)
    private String createdByUsername;

    @Column(name = "queued_at", nullable = false, updatable = false)
    private Instant queuedAt = Instant.now();

    @Column(name = "leased_at")
    private Instant leasedAt;

    @Column(name = "started_at")
    private Instant startedAt;

    @Column(name = "completed_at")
    private Instant completedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    @PreUpdate
    void touchUpdatedAt() {
        this.updatedAt = Instant.now();
    }

    public Long getId() {
        return id;
    }

    public String getJobKey() {
        return jobKey;
    }

    public void setJobKey(String jobKey) {
        this.jobKey = jobKey;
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

    public AssessmentEntity getAssessment() {
        return assessment;
    }

    public void setAssessment(AssessmentEntity assessment) {
        this.assessment = assessment;
    }

    public RunnerAgentEntity getAssignedAgent() {
        return assignedAgent;
    }

    public void setAssignedAgent(RunnerAgentEntity assignedAgent) {
        this.assignedAgent = assignedAgent;
    }

    public String getJobType() {
        return jobType;
    }

    public void setJobType(String jobType) {
        this.jobType = jobType;
    }

    public String getExecutionTarget() {
        return executionTarget;
    }

    public void setExecutionTarget(String executionTarget) {
        this.executionTarget = executionTarget;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public String getPriority() {
        return priority;
    }

    public void setPriority(String priority) {
        this.priority = priority;
    }

    public int getAttemptCount() {
        return attemptCount;
    }

    public void setAttemptCount(int attemptCount) {
        this.attemptCount = attemptCount;
    }

    public int getMaxRetries() {
        return maxRetries;
    }

    public void setMaxRetries(int maxRetries) {
        this.maxRetries = maxRetries;
    }

    public int getTimeoutSeconds() {
        return timeoutSeconds;
    }

    public void setTimeoutSeconds(int timeoutSeconds) {
        this.timeoutSeconds = timeoutSeconds;
    }

    public String getLeaseTokenHash() {
        return leaseTokenHash;
    }

    public void setLeaseTokenHash(String leaseTokenHash) {
        this.leaseTokenHash = leaseTokenHash;
    }

    public Instant getLeaseExpiresAt() {
        return leaseExpiresAt;
    }

    public void setLeaseExpiresAt(Instant leaseExpiresAt) {
        this.leaseExpiresAt = leaseExpiresAt;
    }

    public Map<String, Object> getSandboxPolicyJson() {
        return sandboxPolicyJson;
    }

    public void setSandboxPolicyJson(Map<String, Object> sandboxPolicyJson) {
        this.sandboxPolicyJson = sandboxPolicyJson == null ? new HashMap<>() : new HashMap<>(sandboxPolicyJson);
    }

    public Map<String, Object> getRequestPayloadJson() {
        return requestPayloadJson;
    }

    public void setRequestPayloadJson(Map<String, Object> requestPayloadJson) {
        this.requestPayloadJson = requestPayloadJson == null ? new HashMap<>() : new HashMap<>(requestPayloadJson);
    }

    public Map<String, Object> getResultSummaryJson() {
        return resultSummaryJson;
    }

    public void setResultSummaryJson(Map<String, Object> resultSummaryJson) {
        this.resultSummaryJson = resultSummaryJson == null ? new HashMap<>() : new HashMap<>(resultSummaryJson);
    }

    public String getFailureReason() {
        return failureReason;
    }

    public void setFailureReason(String failureReason) {
        this.failureReason = failureReason;
    }

    public String getCreatedByUsername() {
        return createdByUsername;
    }

    public void setCreatedByUsername(String createdByUsername) {
        this.createdByUsername = createdByUsername;
    }

    public Instant getQueuedAt() {
        return queuedAt;
    }

    public Instant getLeasedAt() {
        return leasedAt;
    }

    public void setLeasedAt(Instant leasedAt) {
        this.leasedAt = leasedAt;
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
}
