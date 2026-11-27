package com.sentinelx.persistence.mongo;

import java.time.Instant;
import java.util.Map;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;
import org.springframework.data.mongodb.core.mapping.Field;

/**
 * MongoDB document storing raw scanner outputs linked to PostgreSQL scan records.
 */
@Document(collection = "scanner_outputs")
public class ScannerOutputDocument {

    @Id
    private String id;

    @Field("scan_id")
    private Long scanId;

    @Field("project_id")
    private Long projectId;

    @Field("asset_id")
    private Long assetId;

    @Field("scanner")
    private String scanner;

    @Field("schema_version")
    private String schemaVersion;

    @Field("raw_payload")
    private Map<String, Object> rawPayload;

    @Field("payload_sha256")
    private String payloadSha256;

    @Field("collected_at")
    private Instant collectedAt = Instant.now();

    public String getId() {
        return id;
    }

    public Long getScanId() {
        return scanId;
    }

    public void setScanId(Long scanId) {
        this.scanId = scanId;
    }

    public Long getProjectId() {
        return projectId;
    }

    public void setProjectId(Long projectId) {
        this.projectId = projectId;
    }

    public Long getAssetId() {
        return assetId;
    }

    public void setAssetId(Long assetId) {
        this.assetId = assetId;
    }

    public String getScanner() {
        return scanner;
    }

    public void setScanner(String scanner) {
        this.scanner = scanner;
    }

    public String getSchemaVersion() {
        return schemaVersion;
    }

    public void setSchemaVersion(String schemaVersion) {
        this.schemaVersion = schemaVersion;
    }

    public Map<String, Object> getRawPayload() {
        return rawPayload;
    }

    public void setRawPayload(Map<String, Object> rawPayload) {
        this.rawPayload = rawPayload;
    }

    public String getPayloadSha256() {
        return payloadSha256;
    }

    public void setPayloadSha256(String payloadSha256) {
        this.payloadSha256 = payloadSha256;
    }

    public Instant getCollectedAt() {
        return collectedAt;
    }

    public void setCollectedAt(Instant collectedAt) {
        this.collectedAt = collectedAt;
    }
}

