package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.ExecutionJobEntity;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ExecutionJobRepository extends JpaRepository<ExecutionJobEntity, Long> {

    @EntityGraph(attributePaths = {"organization", "project", "assessment", "assignedAgent"})
    Optional<ExecutionJobEntity> findByJobKey(String jobKey);

    @EntityGraph(attributePaths = {"organization", "project", "assessment", "assignedAgent"})
    List<ExecutionJobEntity> findByProjectIdOrderByCreatedAtDesc(Long projectId);

    @EntityGraph(attributePaths = {"organization", "project", "assessment", "assignedAgent"})
    List<ExecutionJobEntity> findByAssessmentIdOrderByCreatedAtDesc(Long assessmentId);

    long countByOrganizationIdAndStatusIn(Long organizationId, Collection<String> statuses);

    @EntityGraph(attributePaths = {"organization", "project", "assessment", "assignedAgent"})
    List<ExecutionJobEntity> findByOrganizationIdAndExecutionTargetAndStatusOrderByQueuedAtAsc(
            Long organizationId, String executionTarget, String status);

    @EntityGraph(attributePaths = {"organization", "project", "assessment", "assignedAgent"})
    List<ExecutionJobEntity> findByStatusAndLeaseExpiresAtBefore(String status, Instant cutoff);

    @EntityGraph(attributePaths = {"organization", "project", "assessment", "assignedAgent"})
    List<ExecutionJobEntity> findByStatusAndStartedAtBefore(String status, Instant cutoff);
}
