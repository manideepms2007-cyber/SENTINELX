package com.sentinelx.core;

import jakarta.annotation.PostConstruct;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Fails startup cleanly in staging/production when default development secrets remain active.
 */
@Component
public class ProductionSecurityValidator {

    private static final Set<String> NON_DEV_MODES = Set.of("production", "prod", "staging");
    private static final Set<String> DEV_JWT_DEFAULTS = Set.of(
            "sentinelx-local-dev-only-jwt-secret-key-min-32-chars");
    private static final Set<String> DEV_TOKEN_DEFAULTS = Set.of(
            "sentinelx-local-worker-dev-token");
    private static final Set<String> DEV_DB_PASSWORDS = Set.of(
            "sentinelx_dev_pass",
            "sentinelx_redis_pass",
            "sentinelx_neo4j_pass");

    private final String environmentMode;
    private final String jwtSecret;
    private final String workerSharedToken;
    private final String postgresPassword;
    private final String redisPassword;
    private final String neo4jPassword;

    public ProductionSecurityValidator(
            @Value("${sentinelx.platform.env:development}") String environmentMode,
            @Value("${sentinelx.auth.jwt.secret:}") String jwtSecret,
            @Value("${sentinelx.security-engine.shared-token:}") String workerSharedToken,
            @Value("${spring.datasource.password:}") String postgresPassword,
            @Value("${spring.data.redis.password:}") String redisPassword,
            @Value("${spring.neo4j.authentication.password:}") String neo4jPassword) {
        this.environmentMode = environmentMode;
        this.jwtSecret = jwtSecret;
        this.workerSharedToken = workerSharedToken;
        this.postgresPassword = postgresPassword;
        this.redisPassword = redisPassword;
        this.neo4jPassword = neo4jPassword;
    }

    @PostConstruct
    public void validateOnStartup() {
        String normalized = environmentMode == null ? "" : environmentMode.trim().toLowerCase(Locale.ROOT);
        if (!NON_DEV_MODES.contains(normalized)) {
            return;
        }
        List<String> failures = new ArrayList<>();
        if (isInsecure(jwtSecret, DEV_JWT_DEFAULTS)) {
            failures.add("JWT_SECRET");
        }
        if (isInsecure(workerSharedToken, DEV_TOKEN_DEFAULTS)) {
            failures.add("SENTINELX_WORKER_SHARED_TOKEN");
        }
        if (isInsecure(postgresPassword, DEV_DB_PASSWORDS)) {
            failures.add("POSTGRES_PASSWORD");
        }
        if (isInsecure(redisPassword, DEV_DB_PASSWORDS)) {
            failures.add("REDIS_PASSWORD");
        }
        if (isInsecure(neo4jPassword, DEV_DB_PASSWORDS)) {
            failures.add("NEO4J_PASSWORD");
        }
        if (!failures.isEmpty()) {
            throw new IllegalStateException(
                    "Refusing startup in " + normalized + " mode with insecure/default secrets: "
                            + String.join(", ", failures));
        }
    }

    private static boolean isInsecure(String value, Set<String> devDefaults) {
        if (value == null || value.isBlank()) {
            return true;
        }
        String trimmed = value.trim();
        return trimmed.startsWith("CHANGE_ME_") || devDefaults.contains(trimmed);
    }
}
