package com.sentinelx.authentication;

import com.sentinelx.persistence.entity.AuditLogEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.repository.AuditLogRepository;
import java.util.Map;
import org.slf4j.MDC;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Persists tamper-evident governance and security audit entries.
 */
@Service
public class AuditService {

    private final AuditLogRepository auditLogRepository;

    public AuditService(AuditLogRepository auditLogRepository) {
        this.auditLogRepository = auditLogRepository;
    }

    /**
     * Records an audit entry within the caller's transaction (safe for newly created actors).
     */
    @Transactional(propagation = Propagation.REQUIRED)
    public void record(
            UserEntity actor,
            String actorUsername,
            String action,
            String resourceType,
            String resourceId,
            String outcome,
            String ipAddress,
            Map<String, Object> details) {
        saveAuditEntry(actor, actorUsername, action, resourceType, resourceId, outcome, ipAddress, details);
    }

    /**
     * Records an audit entry in an isolated transaction so denied/failed events survive outer rollbacks.
     * Caller must pass an already-committed actor entity (or null).
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordGuaranteed(
            UserEntity actor,
            String actorUsername,
            String action,
            String resourceType,
            String resourceId,
            String outcome,
            String ipAddress,
            Map<String, Object> details) {
        saveAuditEntry(actor, actorUsername, action, resourceType, resourceId, outcome, ipAddress, details);
    }

    private void saveAuditEntry(
            UserEntity actor,
            String actorUsername,
            String action,
            String resourceType,
            String resourceId,
            String outcome,
            String ipAddress,
            Map<String, Object> details) {
        AuditLogEntity entry = new AuditLogEntity();
        entry.setActorUser(actor);
        entry.setActorUsername((actorUsername == null || actorUsername.isBlank()) ? "anonymous" : actorUsername);
        entry.setAction(action);
        entry.setResourceType(resourceType);
        entry.setResourceId(resourceId);
        entry.setOutcome(outcome);
        entry.setIpAddress(ipAddress);
        entry.setCorrelationId(MDC.get("correlationId"));
        entry.setDetailsJson(details);
        auditLogRepository.save(entry);
    }
}
