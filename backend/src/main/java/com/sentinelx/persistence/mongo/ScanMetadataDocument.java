package com.sentinelx.persistence.mongo;

import java.time.Instant;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;
import org.springframework.data.mongodb.core.mapping.Field;

/**
 * MongoDB document recording scanner runtime execution metadata linked to PostgreSQL scan rows.
 */
@Document(collection = "scan_metadata")
public class ScanMetadataDocument {

    @Id
    private String id;

    @Field("scan_id")
    private Long scanId;

    @Field("scanner")
    private String scanner;

    @Field("target_host")
    private String targetHost;

    @Field("profile")
    private String profile;

    @Field("exit_code")
    private Integer exitCode;

    @Field("duration_ms")
    private Long durationMs;

    @Field("created_at")
    private Instant createdAt = Instant.now();

    public String getId() {
        return id;
    }

    public Long getScanId() {
        return scanId;
    }

    public void setScanId(Long scanId) {
        this.scanId = scanId;
    }

    public String getScanner() {
        return scanner;
    }

    public void setScanner(String scanner) {
        this.scanner = scanner;
    }

    public String getTargetHost() {
        return targetHost;
    }

    public void setTargetHost(String targetHost) {
        this.targetHost = targetHost;
    }

    public String getProfile() {
        return profile;
    }

    public void setProfile(String profile) {
        this.profile = profile;
    }

    public Integer getExitCode() {
        return exitCode;
    }

    public void setExitCode(Integer exitCode) {
        this.exitCode = exitCode;
    }

    public Long getDurationMs() {
        return durationMs;
    }

    public void setDurationMs(Long durationMs) {
        this.durationMs = durationMs;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }
}
