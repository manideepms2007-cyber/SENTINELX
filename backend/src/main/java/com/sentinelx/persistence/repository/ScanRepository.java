package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.ScanEntity;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ScanRepository extends JpaRepository<ScanEntity, Long> {

    @EntityGraph(attributePaths = {"project", "asset", "triggeredBy", "assessment"})
    List<ScanEntity> findByProjectIdOrderByCreatedAtDesc(Long projectId);

    @EntityGraph(attributePaths = {"project", "asset", "triggeredBy", "assessment"})
    List<ScanEntity> findByAssessmentIdOrderByCreatedAtDesc(Long assessmentId);

    @EntityGraph(attributePaths = {"project", "asset", "triggeredBy", "assessment"})
    Optional<ScanEntity> findById(Long id);
}
