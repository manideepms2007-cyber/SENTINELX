// =============================================================================
// SENTINELX - MongoDB Collections, JSON Schema Validators & Indexes
// Target DB: sentinelx_evidence (configurable via MONGO_DB)
// =============================================================================

const targetDbName = process.env.MONGO_DB || "sentinelx_evidence";
const dbRef = db.getSiblingDB(targetDbName);

function ensureCollection(name, validator) {
  const existing = dbRef.getCollectionNames();
  if (!existing.includes(name)) {
    dbRef.createCollection(name, {
      validator: validator,
      validationLevel: "strict",
      validationAction: "error"
    });
  } else {
    dbRef.runCommand({
      collMod: name,
      validator: validator,
      validationLevel: "strict",
      validationAction: "error"
    });
  }
}

// 1. Raw scanner output payloads (ZAP, Semgrep, Trivy, Nmap)
ensureCollection("scanner_outputs", {
  $jsonSchema: {
    bsonType: "object",
    required: ["scan_id", "project_id", "asset_id", "scanner", "schema_version", "raw_payload", "payload_sha256", "collected_at"],
    properties: {
      scan_id: { bsonType: ["int", "long", "string"] },
      project_id: { bsonType: ["int", "long", "string"] },
      asset_id: { bsonType: ["int", "long", "string"] },
      scanner: { enum: ["OWASP_ZAP", "API_SECURITY", "AI_LLM_SECURITY", "SEMGREP", "TRIVY", "GITLEAKS", "NMAP", "REST_ASSURED"] },
      schema_version: { bsonType: "string" },
      raw_payload: { bsonType: "object" },
      payload_sha256: { bsonType: "string", pattern: "^[a-fA-F0-9]{64}$" },
      collected_at: { bsonType: "date" }
    }
  }
});
dbRef.scanner_outputs.createIndex({ scan_id: 1, scanner: 1 }, { unique: true });
dbRef.scanner_outputs.createIndex({ project_id: 1, collected_at: -1 });
dbRef.scanner_outputs.createIndex({ payload_sha256: 1 });

// 2. Security assessment narrative and evidence documents
ensureCollection("security_assessment_documents", {
  $jsonSchema: {
    bsonType: "object",
    required: ["assessment_id", "project_id", "scan_id", "title", "findings", "status", "created_at"],
    properties: {
      assessment_id: { bsonType: "string" },
      project_id: { bsonType: ["int", "long", "string"] },
      scan_id: { bsonType: ["int", "long", "string"] },
      title: { bsonType: "string", minLength: 3 },
      findings: { bsonType: "array" },
      status: { enum: ["DRAFT", "IN_REVIEW", "APPROVED", "ARCHIVED"] },
      created_at: { bsonType: "date" }
    }
  }
});
dbRef.security_assessment_documents.createIndex({ assessment_id: 1 }, { unique: true });
dbRef.security_assessment_documents.createIndex({ project_id: 1, status: 1, created_at: -1 });

// 3. Structured application and scanner logs (with 30-day TTL)
ensureCollection("application_logs", {
  $jsonSchema: {
    bsonType: "object",
    required: ["service", "level", "message", "timestamp"],
    properties: {
      service: { bsonType: "string" },
      level: { enum: ["DEBUG", "INFO", "WARN", "ERROR"] },
      correlation_id: { bsonType: ["string", "null"] },
      message: { bsonType: "string" },
      context: { bsonType: "object" },
      timestamp: { bsonType: "date" }
    }
  }
});
dbRef.application_logs.createIndex({ timestamp: 1 }, { expireAfterSeconds: 2592000 });
dbRef.application_logs.createIndex({ service: 1, level: 1, timestamp: -1 });
dbRef.application_logs.createIndex({ correlation_id: 1 });

// 4. Scanner execution telemetry & metadata
ensureCollection("scan_metadata", {
  $jsonSchema: {
    bsonType: "object",
    required: ["scan_id", "scanner", "target_host", "profile", "exit_code", "duration_ms", "created_at"],
    properties: {
      scan_id: { bsonType: ["int", "long", "string"] },
      scanner: { enum: ["OWASP_ZAP", "API_SECURITY", "AI_LLM_SECURITY", "SEMGREP", "TRIVY", "GITLEAKS", "NMAP", "REST_ASSURED"] },
      target_host: { bsonType: "string" },
      profile: { enum: ["SAFE", "STANDARD", "PASSIVE"] },
      exit_code: { bsonType: ["int", "long"] },
      duration_ms: { bsonType: ["int", "long"], minimum: 0 },
      created_at: { bsonType: "date" }
    }
  }
});
dbRef.scan_metadata.createIndex({ scan_id: 1 }, { unique: true });
dbRef.scan_metadata.createIndex({ target_host: 1, created_at: -1 });

print("SentinelX MongoDB collections, validators, and indexes verified for DB: " + targetDbName);

