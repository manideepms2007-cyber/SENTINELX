package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.AssetEntity;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface AssetRepository extends JpaRepository<AssetEntity, Long> {

    @EntityGraph(attributePaths = {"project", "authorizedBy"})
    List<AssetEntity> findByProjectId(Long projectId);

    @EntityGraph(attributePaths = {"project", "authorizedBy"})
    List<AssetEntity> findByProjectIdAndAuthorizedTrue(Long projectId);

    @EntityGraph(attributePaths = {"project", "authorizedBy"})
    List<AssetEntity> findByAuthorizedTrue();

    @EntityGraph(attributePaths = {"project", "authorizedBy"})
    Optional<AssetEntity> findByIdAndProjectId(Long id, Long projectId);

    @Query("select a from AssetEntity a where a.project.id = :projectId "
            + "and lower(a.baseUrlOrHost) = lower(:baseUrlOrHost)")
    Optional<AssetEntity> findByProjectIdAndBaseUrlOrHostIgnoreCase(
            @Param("projectId") Long projectId,
            @Param("baseUrlOrHost") String baseUrlOrHost);
}
