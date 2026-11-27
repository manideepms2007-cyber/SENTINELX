# MongoDB Evidence Store (`database/mongodb`)

Stores semi-structured raw tool evidence and telemetry across four schema-validated collections:
- `scanner_outputs`: Raw JSON payloads with mandatory 64-char `payload_sha256` integrity hash.
- `security_assessment_documents`: Structured assessment narratives and review states.
- `application_logs`: Structured logs with a 30-day (`2592000s`) TTL index.
- `scan_metadata`: Execution telemetry, target host, and duration metrics.

Initialize collections, strict `$jsonSchema` validators, and indexes:
```powershell
Get-Content .\database\mongodb\init-collections.js | docker exec -i sentinelx-mongodb mongosh -u sentinelx_mongo -p <password> --authenticationDatabase admin
```

