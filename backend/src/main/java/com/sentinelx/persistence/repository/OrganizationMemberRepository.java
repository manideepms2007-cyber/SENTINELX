package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.OrganizationMemberEntity;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;

public interface OrganizationMemberRepository extends JpaRepository<OrganizationMemberEntity, Long> {

    @EntityGraph(attributePaths = {"organization", "organization.owner", "user", "user.role"})
    Optional<OrganizationMemberEntity> findByOrganizationIdAndUserId(Long organizationId, Long userId);

    @EntityGraph(attributePaths = {"organization", "organization.owner", "user", "user.role"})
    Optional<OrganizationMemberEntity> findByOrganizationSlugAndUserId(String slug, Long userId);

    @EntityGraph(attributePaths = {"organization", "organization.owner", "user", "user.role"})
    List<OrganizationMemberEntity> findByUserId(Long userId);

    @EntityGraph(attributePaths = {"organization", "user", "user.role"})
    List<OrganizationMemberEntity> findByOrganizationId(Long organizationId);
}
