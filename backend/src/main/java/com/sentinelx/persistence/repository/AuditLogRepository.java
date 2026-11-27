package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.AuditLogEntity;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AuditLogRepository extends JpaRepository<AuditLogEntity, Long> {

    List<AuditLogEntity> findByResourceTypeAndResourceId(String resourceType, String resourceId);

    List<AuditLogEntity> findTop100ByOrderByCreatedAtDesc();

    List<AuditLogEntity> findTop100ByActionOrderByCreatedAtDesc(String action);
}
