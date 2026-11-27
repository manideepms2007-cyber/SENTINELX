package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.BugReportEntity;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface BugReportRepository extends JpaRepository<BugReportEntity, Long> {
    Optional<BugReportEntity> findByBugKey(String bugKey);
}

