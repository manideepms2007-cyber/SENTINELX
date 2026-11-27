package com.sentinelx.persistence.redis;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

/**
 * Manages SentinelX Redis caching, temporary scan state, and asynchronous job status hashes.
 */
@Service
public class RedisStateService {

    private static final Duration DEFAULT_CACHE_TTL = Duration.ofMinutes(5);
    private static final Duration DEFAULT_SCAN_TTL = Duration.ofHours(1);
    private static final Duration DEFAULT_JOB_TTL = Duration.ofHours(24);

    private final StringRedisTemplate redisTemplate;

    public RedisStateService(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    public void cacheValue(String key, String value) {
        redisTemplate.opsForValue().set(key, value, DEFAULT_CACHE_TTL);
    }

    public Optional<String> getCachedValue(String key) {
        return Optional.ofNullable(redisTemplate.opsForValue().get(key));
    }

    public void setScanState(String scanId, String status, int progressPct, String scanner, String targetHost) {
        String key = "sentinelx:scan:state:" + scanId;
        redisTemplate.opsForHash().putAll(key, Map.of(
                "status", status,
                "progressPct", String.valueOf(progressPct),
                "scanner", scanner,
                "targetHost", targetHost,
                "updatedAt", Instant.now().toString()));
        redisTemplate.expire(key, DEFAULT_SCAN_TTL);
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

    public void deleteKey(String key) {
        redisTemplate.delete(key);
    }
}

