package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.ApiKeyEntity;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ApiKeyRepository extends JpaRepository<ApiKeyEntity, Long> {

    @EntityGraph(attributePaths = {"organization", "project", "createdBy", "createdBy.role"})
    Optional<ApiKeyEntity> findByKeyHash(String keyHash);

    @EntityGraph(attributePaths = {"organization", "project", "createdBy"})
    List<ApiKeyEntity> findByOrganizationIdOrderByCreatedAtDesc(Long organizationId);

    @EntityGraph(attributePaths = {"organization", "project", "createdBy"})
    Optional<ApiKeyEntity> findByIdAndOrganizationId(Long id, Long organizationId);
}
