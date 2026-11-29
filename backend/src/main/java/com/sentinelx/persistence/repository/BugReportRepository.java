package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.BugReportEntity;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;

public interface BugReportRepository extends JpaRepository<BugReportEntity, Long> {
    Optional<BugReportEntity> findByBugKey(String bugKey);

    @EntityGraph(attributePaths = {"project", "testExecution", "testExecution.testCase", "reportedBy"})
    List<BugReportEntity> findByProjectIdOrderByCreatedAtDesc(Long projectId);

    @EntityGraph(attributePaths = {"project", "testExecution", "testExecution.testCase", "reportedBy"})
    Optional<BugReportEntity> findByIdAndProjectId(Long id, Long projectId);
}

