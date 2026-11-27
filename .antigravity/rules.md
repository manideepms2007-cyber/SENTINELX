# SENTINELX Agent & Developer Runtime Rules (Windows / PowerShell 5.1)

Follow these automatic detection and recovery rules whenever developing, testing, or running SENTINELX services on Windows 11 with PowerShell 5.1.

## 1. Safety & Scope Invariants
- Never commit `.env`, secrets, private keys, or database dump artifacts (`database/backups/*.dump`, `*.archive.gz`, `*.rdb`).
- Never weaken authorized target scope guards (`TargetScopeGuard` / `AllowlistGuard` / `chk_assets_auth_requires_ref`).
- Preserve existing non-SENTINELX Docker containers (e.g., `wallet-trace-*` running on default ports `5432`, `6379`, `7474`, `7687`, `9092`).

## 2. Automatic Windows Error-Handling Rules

1. **`os error 4551` / `An Application Control policy has blocked this file`**
   - **Cause:** Windows Smart App Control blocks unsigned `.venv\Scripts\*.exe` shims created by `uv` (`uvicorn.exe`, `pytest.exe`, `ruff.exe`), or unsigned `.venv\Scripts\python.exe` / native wheel DLLs.
   - **Action:** Treat as a binary-execution policy block — **not** a missing package installation.
   - Retry using `python -m <module>` (`uv run --no-sync python -m pytest -v`, `uv run --no-sync python -m ruff check .`, `uv run --no-sync --directory security-engine python -m uvicorn ...`).
   - If `.venv\Scripts\python.exe` itself still triggers `os error 4551`, fall back to the signed system Python 3.12 interpreter (`py -3.12` if registered, or the path from `uv python find 3.12 --no-python-downloads`, e.g., `%LOCALAPPDATA%\Programs\Python\Python312\python.exe`) with workspace `PYTHONPATH`:
     ```powershell
     $env:PYTHONPATH = "security-engine\src;ai-engine\src;forensics-engine\src;.venv\Lib\site-packages"
     & (uv python find 3.12 --no-python-downloads) -m <module>   # or: py -3.12 -m <module>
     ```
   - Use pure-Python PostgreSQL driver `pg8000` instead of `psycopg-binary`.

2. **`no service selected` from `docker compose`**
   - **Cause:** PowerShell `-File .\scripts\dev-up.ps1 -Profiles core,docs,graph` passes comma-separated values as a single string rather than an array.
   - **Action:** Always use the comma-normalizing [`scripts/dev-up.ps1`](../scripts/dev-up.ps1) or pass explicit `--profile <name>` flags when invoking `docker compose` directly.

3. **`running scripts is disabled on this system` / `npm.ps1 cannot be loaded`**
   - **Cause:** Restrictive Windows PowerShell execution policy blocks `.ps1` wrapper shims such as `npm.ps1` or `npx.ps1`.
   - **Action:** Always invoke `npm.cmd` and `npx.cmd` instead of `npm` / `npx`, and run project PowerShell scripts via `powershell -ExecutionPolicy Bypass -File ...`.

4. **`port is already allocated` / `Bind for ... failed`**
   - **Cause:** Host ports conflict with another local project (such as `wallet-trace-*` on `5432`, `6379`, `7474`/`7687`, `9092`) or `.env` was not loaded into the shell process.
   - **Action:** Inspect `docker ps --format "table {{.Names}}\t{{.Ports}}"` and `.env`, confirm `.env` was loaded into `$env:*` in the current shell session, and report the conflicting container/PID. Use non-conflicting `.env` ports (`POSTGRES_PORT=5433`, `REDIS_PORT=6380`, `NEO4J_HTTP_PORT=7475`, `NEO4J_BOLT_PORT=7688`, `KAFKA_PORT=9093`).

5. **`error during connect` / `dockerDesktopLinuxEngine` not found**
   - **Cause:** Docker Desktop is stopped or still starting.
   - **Action:** Stop container operations immediately and prompt the user to start Docker Desktop and wait for the Linux engine to report ready before retrying.

6. **`Connection refused` during `init-all.ps1` or Spring Boot Flyway startup**
   - **Cause:** Either `.env` was not loaded into the PowerShell process (causing Spring Boot to connect to default ports `5432`/`6379` instead of `.env` overrides `5433`/`6380`), or database containers have not passed readiness checks yet.
   - **Action:** Ensure `.env` is loaded into process environment variables (or run [`scripts/run-backend.ps1`](../scripts/run-backend.ps1) / [`scripts/run-security-engine.ps1`](../scripts/run-security-engine.ps1)) and poll container health before retrying.

7. **Missing `.env`**
   - **Cause:** Fresh checkout or local cleanup removed `.env`.
   - **Action:** Automatically copy `.env.example` to `.env` (`Copy-Item .env.example .env`) before running setup or startup commands. Do not alter `.env.example` secrets; never commit `.env`.
