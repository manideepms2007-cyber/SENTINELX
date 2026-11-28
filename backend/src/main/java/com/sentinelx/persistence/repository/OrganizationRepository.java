package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.OrganizationEntity;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;

public interface OrganizationRepository extends JpaRepository<OrganizationEntity, Long> {

    @EntityGraph(attributePaths = "owner")
    Optional<OrganizationEntity> findBySlug(String slug);

    @EntityGraph(attributePaths = "owner")
    List<OrganizationEntity> findByOwnerId(Long ownerId);
}
