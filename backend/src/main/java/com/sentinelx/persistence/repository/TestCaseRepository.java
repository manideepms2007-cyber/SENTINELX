package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.TestCaseEntity;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface TestCaseRepository extends JpaRepository<TestCaseEntity, Long> {
    List<TestCaseEntity> findByProjectId(Long projectId);

    List<TestCaseEntity> findByProjectIdOrderByCaseKeyAsc(Long projectId);

    Optional<TestCaseEntity> findByProjectIdAndCaseKey(Long projectId, String caseKey);
}

