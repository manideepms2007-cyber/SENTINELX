package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.SecurityEventEntity;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface SecurityEventRepository extends JpaRepository<SecurityEventEntity, Long> {
    List<SecurityEventEntity> findByProjectIdOrderByOccurredAtDesc(Long projectId);
}

