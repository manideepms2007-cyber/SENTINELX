package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.AssessmentEntity;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AssessmentRepository extends JpaRepository<AssessmentEntity, Long> {

    @EntityGraph(attributePaths = {"organization", "project", "asset", "triggeredBy", "parentAssessment"})
    Optional<AssessmentEntity> findByAssessmentKey(String assessmentKey);

    @EntityGraph(attributePaths = {"organization", "project", "asset", "triggeredBy", "parentAssessment"})
    List<AssessmentEntity> findByProjectIdOrderByCreatedAtDesc(Long projectId);

    @EntityGraph(attributePaths = {"organization", "project", "asset", "triggeredBy", "parentAssessment"})
    List<AssessmentEntity> findByOrganizationIdOrderByCreatedAtDesc(Long organizationId);
}
