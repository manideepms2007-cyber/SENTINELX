package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.AssetEntity;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AssetRepository extends JpaRepository<AssetEntity, Long> {
    List<AssetEntity> findByProjectId(Long projectId);

    List<AssetEntity> findByProjectIdAndAuthorizedTrue(Long projectId);
}

