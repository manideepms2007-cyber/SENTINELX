# Database Backup & Recovery Strategy (`database/backups`)

## Objectives
- **RPO (Local/Lab):** Daily or pre-migration snapshot (`24h` max; on-demand before schema changes).
- **RTO:** `< 10 minutes` via `pg_restore`, `mongorestore`, and RDB/Cypher reload.
- **Security:** Generated dump artifacts (`*.dump`, `*.archive.gz`, `*.rdb`, timestamped folders) MUST NEVER be committed to Git. Encrypt off-host backups before cloud upload (Phase 14).

## Usage
Create backups for all running database containers:
```powershell
powershell -ExecutionPolicy Bypass -File .\database\backups\backup-databases.ps1 -Target all
```
Restore a PostgreSQL dump:
```powershell
powershell -ExecutionPolicy Bypass -File .\database\backups\restore-postgres.ps1 -DumpFile .\database\backups\<timestamp>\postgres_sentinelx.dump
```

