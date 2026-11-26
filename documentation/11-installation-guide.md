# 11. Installation Guide

## Verified Toolchain (Windows 11)
- **Java:** Eclipse Temurin JDK 21 LTS (`JAVA_HOME` configured)
- **Build:** Apache Maven 3.9.16+
- **Python:** Python 3.12.x + `uv`
- **Frontend:** Node.js 24.x LTS + `npm`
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
5. Verify Java builds, static checks, and tests:
   ```powershell
   mvn -f backend/pom.xml checkstyle:check test
   mvn -f qa-engine/pom.xml checkstyle:check test
   uv run pytest
   uv run ruff check .
   npm.cmd --prefix frontend test
   npm.cmd --prefix frontend run lint
   npm.cmd --prefix frontend run build
   ```
6. Start infrastructure profiles only as needed (e.g., Phase 2+):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\dev-up.ps1 -Profiles core
   ```

