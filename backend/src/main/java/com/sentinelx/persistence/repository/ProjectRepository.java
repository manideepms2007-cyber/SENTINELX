package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.ProjectEntity;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ProjectRepository extends JpaRepository<ProjectEntity, Long> {

    @EntityGraph(attributePaths = "owner")
    Optional<ProjectEntity> findByProjectKey(String projectKey);

    @Override
    @EntityGraph(attributePaths = "owner")
    List<ProjectEntity> findAll();
}
