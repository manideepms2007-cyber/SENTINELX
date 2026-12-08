package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.AiRcaReportEntity;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AiRcaReportRepository extends JpaRepository<AiRcaReportEntity, Long> {
    List<AiRcaReportEntity> findByProjectIdOrderByCreatedAtDesc(Long projectId);
}
