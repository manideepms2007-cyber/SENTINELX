package com.sentinelx.persistence.redis;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

/**
 * Manages SentinelX Redis caching, temporary scan state, job status hashes,
 * JWT revocation entries, and project allowlist caches.
 */
@Service
public class RedisStateService {

    private static final Logger log = LoggerFactory.getLogger(RedisStateService.class);
    private static final Duration DEFAULT_CACHE_TTL = Duration.ofMinutes(5);
    private static final Duration DEFAULT_SCAN_TTL = Duration.ofHours(1);
    private static final Duration DEFAULT_JOB_TTL = Duration.ofHours(24);
    private static final String ALLOWLIST_KEY_PREFIX = "sentinelx:cache:allowlist:";
    private static final String REVOKED_TOKEN_PREFIX = "sentinelx:jwt:revoked:";

    private final StringRedisTemplate redisTemplate;
    private final boolean failClosedOnRedisError;
    private final ConcurrentHashMap<String, Instant> localRevokedJtis = new ConcurrentHashMap<>();

    public RedisStateService(StringRedisTemplate redisTemplate) {
        this(redisTemplate, false);
    }

    @Autowired
    public RedisStateService(
            StringRedisTemplate redisTemplate,
            @Value("${sentinelx.auth.fail-closed-on-redis-error:false}") boolean failClosedOnRedisError) {
        this.redisTemplate = redisTemplate;
        this.failClosedOnRedisError = failClosedOnRedisError;
    }

    public void cacheValue(String key, String value) {
        redisTemplate.opsForValue().set(key, value, DEFAULT_CACHE_TTL);
    }

    public Optional<String> getCachedValue(String key) {
        return Optional.ofNullable(redisTemplate.opsForValue().get(key));
    }

    public void cacheAllowlist(String projectKey, List<String> allowedTargets) {
        String joined = String.join("\n", allowedTargets);
        try {
            redisTemplate.opsForValue().set(ALLOWLIST_KEY_PREFIX + projectKey, joined, DEFAULT_CACHE_TTL);
        } catch (RuntimeException ex) {
            log.debug("Redis allowlist cache write skipped for {}: {}", projectKey, ex.getMessage());
        }
    }

    public Optional<List<String>> getCachedAllowlist(String projectKey) {
        try {
            String raw = redisTemplate.opsForValue().get(ALLOWLIST_KEY_PREFIX + projectKey);
            if (raw == null) {
                return Optional.empty();
            }
            if (raw.isBlank()) {
                return Optional.of(List.of());
            }
            return Optional.of(Arrays.stream(raw.split("\\R"))
                    .map(String::trim)
                    .filter(s -> !s.isEmpty())
                    .toList());
        } catch (RuntimeException ex) {
            log.debug("Redis allowlist cache read skipped for {}: {}", projectKey, ex.getMessage());
            return Optional.empty();
        }
    }

    public void evictAllowlist(String projectKey) {
        try {
            redisTemplate.delete(ALLOWLIST_KEY_PREFIX + projectKey);
        } catch (RuntimeException ex) {
            log.debug("Redis allowlist cache eviction skipped for {}: {}", projectKey, ex.getMessage());
        }
    }

    public void revokeAccessToken(String jti, Duration ttl) {
        if (jti == null || jti.isBlank() || ttl.isNegative() || ttl.isZero()) {
            return;
        }
        Instant now = Instant.now();
        if (localRevokedJtis.size() > 1024) {
            localRevokedJtis.entrySet().removeIf(entry -> entry.getValue().isBefore(now));
        }
        localRevokedJtis.put(jti, now.plus(ttl));
        try {
            redisTemplate.opsForValue().set(REVOKED_TOKEN_PREFIX + jti, "REVOKED", ttl);
        } catch (RuntimeException ex) {
            log.warn("Redis token revocation unavailable for jti {} (kept in local fallback): {}",
                    jti, ex.getMessage());
        }
    }

    public boolean isAccessTokenRevoked(String jti) {
        if (jti == null || jti.isBlank()) {
            return false;
        }
        Instant localExpiry = localRevokedJtis.get(jti);
        if (localExpiry != null) {
            if (localExpiry.isAfter(Instant.now())) {
                return true;
            }
            localRevokedJtis.remove(jti, localExpiry);
        }
        try {
            return Boolean.TRUE.equals(redisTemplate.hasKey(REVOKED_TOKEN_PREFIX + jti));
        } catch (RuntimeException ex) {
            log.warn("Redis revocation check unavailable for jti {}: {}", jti, ex.getMessage());
            return failClosedOnRedisError;
        }
    }

    public void setScanState(String scanId, String status, int progressPct, String scanner, String targetHost) {
        String key = "sentinelx:scan:state:" + scanId;
        try {
            redisTemplate.opsForHash().putAll(key, Map.of(
                    "status", status,
                    "progressPct", String.valueOf(progressPct),
                    "scanner", scanner,
                    "targetHost", targetHost,
                    "updatedAt", Instant.now().toString()));
            redisTemplate.expire(key, DEFAULT_SCAN_TTL);
        } catch (RuntimeException ex) {
            log.debug("Redis scan state cache skipped for {}: {}", scanId, ex.getMessage());
        }
    }

    public Map<Object, Object> getScanState(String scanId) {
        return redisTemplate.opsForHash().entries("sentinelx:scan:state:" + scanId);
    }

    public void setJobStatus(String jobId, String jobType, String status, String correlationId, String message) {
        String key = "sentinelx:job:status:" + jobId;
        redisTemplate.opsForHash().putAll(key, Map.of(
                "jobType", jobType,
                "status", status,
                "correlationId", correlationId,
                "message", message,
                "updatedAt", Instant.now().toString()));
        redisTemplate.expire(key, DEFAULT_JOB_TTL);
    }

    public Map<Object, Object> getJobStatus(String jobId) {
        return redisTemplate.opsForHash().entries("sentinelx:job:status:" + jobId);
    }

    public void setAssessmentState(
            String assessmentKey,
            String status,
            String mode,
            int categoryCount,
            String projectKey) {
        String key = "sentinelx:assessment:state:" + assessmentKey;
        try {
            redisTemplate.opsForHash().putAll(key, Map.of(
                    "status", status,
                    "mode", mode,
                    "categoryCount", String.valueOf(categoryCount),
                    "projectKey", projectKey,
                    "updatedAt", Instant.now().toString()));
            redisTemplate.expire(key, DEFAULT_JOB_TTL);
        } catch (RuntimeException ex) {
            log.debug("Redis assessment state cache skipped for {}: {}", assessmentKey, ex.getMessage());
        }
    }

    public Map<Object, Object> getAssessmentState(String assessmentKey) {
        try {
            return redisTemplate.opsForHash().entries("sentinelx:assessment:state:" + assessmentKey);
        } catch (RuntimeException ex) {
            log.debug("Redis assessment state read skipped for {}: {}", assessmentKey, ex.getMessage());
            return Map.of();
        }
    }

    public void deleteKey(String key) {
        redisTemplate.delete(key);
    }
}
