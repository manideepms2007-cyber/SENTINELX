package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.ProjectEntity;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ProjectRepository extends JpaRepository<ProjectEntity, Long> {

    @EntityGraph(attributePaths = {"owner", "organization"})
    Optional<ProjectEntity> findByProjectKey(String projectKey);

    @EntityGraph(attributePaths = {"owner", "organization"})
    List<ProjectEntity> findByOrganizationId(Long organizationId);

    @EntityGraph(attributePaths = {"owner", "organization"})
    List<ProjectEntity> findByOrganizationIdIn(Collection<Long> organizationIds);

    @Override
    @EntityGraph(attributePaths = {"owner", "organization"})
    List<ProjectEntity> findAll();
}
