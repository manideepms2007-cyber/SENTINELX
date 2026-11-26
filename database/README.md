# SentinelX Database Architecture Workspace

This directory manages database schemas, migrations, indexes, and backup procedures across four polyglot engines (implemented in Phase 2):
- `postgres/`: Flyway SQL migrations for Users, Roles, Projects, Assets, Scans, Vulnerabilities, Test Cases, Executions, Bugs, Events, and Audit Logs.
- `mongodb/`: Collection schemas and indexes for raw scanner evidence and assessment documents.
- `neo4j/`: Cypher constraints and graph relationship models (Application -> Asset -> Vulnerability -> Dependency).
- `redis/`: Keyspace TTL conventions for scan job status, rate limiting, and session caching.
- `backups/`: Automated dump/restore helper scripts (generated dump binaries are gitignored).

