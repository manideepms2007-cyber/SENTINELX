package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.QaEvidenceArtifactEntity;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface QaEvidenceArtifactRepository extends JpaRepository<QaEvidenceArtifactEntity, Long> {

    List<QaEvidenceArtifactEntity> findByAssessmentIdOrderByCreatedAtDesc(Long assessmentId);

    List<QaEvidenceArtifactEntity> findByExecutionJobIdOrderByCreatedAtDesc(Long executionJobId);
}
