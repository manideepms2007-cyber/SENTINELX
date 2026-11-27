# 11. Installation Guide

## Verified Toolchain (Windows 11)
- **Java:** Eclipse Temurin JDK 21 LTS (`JAVA_HOME` configured)
- **Build:** Apache Maven 3.9.16+
- **Python:** Python 3.12.x + `uv`
- **Frontend:** Node.js 24.x LTS + `npm.cmd`
- **Containers:** Docker Desktop + Docker Compose v2+
- **Network / Repo CLIs:** Nmap, Git, GitHub CLI (`gh`)

## Setup Steps
1. Verify environment tools:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\check-env.ps1
   ```
2. Copy environment template:
   ```powershell
   Copy-Item .env.example .env
   ```
3. Sync Python workspace dependencies (creates local `.venv` using Python 3.12):
   ```powershell
   uv sync --python 3.12
   ```
4. Install frontend dependencies (use `npm.cmd` if PowerShell blocks `.ps1` wrappers):
   ```powershell
   npm.cmd --prefix frontend install
   ```
5. Verify Java builds, static checks, and tests *(use `python -m` so Windows Smart App Control does not block unsigned `.venv\Scripts\*.exe` shims)*:
   ```powershell
   mvn -f backend/pom.xml checkstyle:check test
   mvn -f qa-engine/pom.xml checkstyle:check test
   uv run --no-sync python -m pytest -v
   uv run --no-sync python -m ruff check .
   npm.cmd --prefix frontend test
   npm.cmd --prefix frontend run lint
   npm.cmd --prefix frontend run build
   ```
6. Start the polyglot database containers (`core`, `docs`, `graph`) and initialize MongoDB validators & Neo4j constraints:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\dev-up.ps1 -Profiles core,docs,graph
   powershell -ExecutionPolicy Bypass -File .\database\init-all.ps1
   ```
   *(If default ports `5432`, `6379`, `7474`/`7687`, or `9092` are occupied by another local project, override `POSTGRES_PORT`, `REDIS_PORT`, `NEO4J_HTTP_PORT`, `NEO4J_BOLT_PORT`, and `KAFKA_PORT` in `.env` before starting Compose.)*
7. Launch services locally (loads `.env` automatically into the process environment):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\run-backend.ps1
   powershell -ExecutionPolicy Bypass -File .\scripts\run-security-engine.ps1
   npm.cmd --prefix frontend run dev
   ```
8. Run live polyglot database integration tests (with `.env` loaded into the PowerShell session):
   ```powershell
   $env:SENTINELX_DB_INTEGRATION = "true"
   mvn -f backend/pom.xml checkstyle:check test
   uv run --no-sync python -m pytest -v
   ```
9. Verify PostgreSQL schema objects & create a local backup snapshot:
   ```powershell
   Get-Content .\database\postgres\01-schema-verification.sql | docker exec -i sentinelx-postgres psql -U sentinelx_app -d sentinelx
   powershell -ExecutionPolicy Bypass -File .\database\backups\backup-databases.ps1 -Target all
   ```

