package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.ScanEntity;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ScanRepository extends JpaRepository<ScanEntity, Long> {
    List<ScanEntity> findByProjectIdOrderByCreatedAtDesc(Long projectId);
}

