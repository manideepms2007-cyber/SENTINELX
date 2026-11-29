package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.TestExecutionEntity;
import java.util.List;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;

public interface TestExecutionRepository extends JpaRepository<TestExecutionEntity, Long> {
    List<TestExecutionEntity> findByExecutionBatchId(String executionBatchId);

    @EntityGraph(attributePaths = {"testCase", "asset", "executedBy"})
    List<TestExecutionEntity> findByAssessmentIdOrderByExecutedAtDesc(Long assessmentId);

    @EntityGraph(attributePaths = {"testCase", "asset", "executedBy"})
    List<TestExecutionEntity> findByAssetProjectIdOrderByExecutedAtDesc(Long projectId);
}

