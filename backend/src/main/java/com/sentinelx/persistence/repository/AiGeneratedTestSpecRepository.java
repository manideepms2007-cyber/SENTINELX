package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.AiGeneratedTestSpecEntity;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AiGeneratedTestSpecRepository extends JpaRepository<AiGeneratedTestSpecEntity, Long> {
    List<AiGeneratedTestSpecEntity> findByProjectIdOrderByCreatedAtDesc(Long projectId);

    Optional<AiGeneratedTestSpecEntity> findByProjectIdAndDedupFingerprint(
            Long projectId, String dedupFingerprint);

    Optional<AiGeneratedTestSpecEntity> findByIdAndProjectId(Long id, Long projectId);
}
