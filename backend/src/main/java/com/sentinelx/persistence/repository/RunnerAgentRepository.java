package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.RunnerAgentEntity;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RunnerAgentRepository extends JpaRepository<RunnerAgentEntity, Long> {

    @EntityGraph(attributePaths = {"organization"})
    Optional<RunnerAgentEntity> findByAgentKey(String agentKey);

    List<RunnerAgentEntity> findByOrganizationIdOrderByCreatedAtDesc(Long organizationId);

    List<RunnerAgentEntity> findByStatusInAndLastHeartbeatAtBefore(
            Collection<String> statuses, Instant cutoff);
}
