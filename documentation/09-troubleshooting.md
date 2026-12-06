# 09. Troubleshooting Guide

Common setup and runtime issues across Windows 11, Linux/macOS, Docker Compose, and local testing engines:

---

## 1. `Connection refused` or Port Already Allocated (`5432`, `6379`, `7474`, `7687`, `9092`)

**Cause:** Another local service occupies default database ports, or `.env` port overrides were not loaded into the active shell before starting Maven/Spring Boot.

**Resolution:**
1. Override conflicting ports in `.env` (for example `POSTGRES_PORT=5433`, `REDIS_PORT=6380`, `NEO4J_HTTP_PORT=7475`, `NEO4J_BOLT_PORT=7688`, `KAFKA_PORT=9093`).
2. Always use the launcher scripts (`.\scripts\run-backend.ps1`, `.\scripts\run-security-engine.ps1`) or load `.env` into your current PowerShell session before running `mvn` integration tests:
   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   . .\scripts\load-env.ps1
   ```
3. Check running containers via `docker ps --format "table {{.Names}}\t{{.Ports}}"`.

---

## 2. Missing `.env` File

**Resolution:** Copy the template before running Compose or backend services:

```powershell
Copy-Item .env.example .env
```

---

## 3. Windows Smart App Control (`os error 4551` / Application Control Policy Blocked File)

**Cause:** Windows Application Control blocks unsigned `.venv\Scripts\pytest.exe`, `ruff.exe`, or `uvicorn.exe` shims created by `uv`.

**Resolution:** Always invoke modules with `python -m`:

```powershell
uv run --no-sync python -m pytest -v
uv run --no-sync python -m ruff check .
```

`.\scripts\run-security-engine.ps1` automatically handles signed interpreter resolution and `PYTHONPATH` fallback.

---

## 4. PowerShell Execution Policy Blocks `npm` / `.ps1` Scripts

**Cause:** Restricted PowerShell execution policy rejects `npm.ps1` and `npx.ps1`.

**Resolution:** Invoke `npm.cmd` and `npx.cmd` instead of `npm` / `npx`, and run repository scripts with `-ExecutionPolicy Bypass`:

```powershell
npm.cmd --prefix frontend run dev
powershell -ExecutionPolicy Bypass -File .\scripts\dev-up.ps1 -Profiles core,docs,graph
```

---

## 5. `docker compose`: `no service selected` When Using Comma-Separated Profiles

**Cause:** Passing `-Profiles core,docs,graph` as a plain string from `powershell -File` can prevent array splitting if handled naively.

**Resolution:** Use `.\scripts\dev-up.ps1` (which normalizes comma-separated lists) or pass explicit Compose flags directly:

```powershell
docker compose --profile core --profile docs --profile graph up -d
```

---

## 6. Docker Engine Not Running (`dockerDesktopLinuxEngine` Not Found)

**Resolution:** Start Docker Desktop (or the Linux Docker daemon), wait for the engine to report healthy, and re-run `.\scripts\dev-up.ps1`.

---

## 7. Production Startup Fails Immediately (`ProductionSecurityValidator`)

**Cause:** `SENTINELX_ENV` is set to `production` or `staging` while `JWT_SECRET`, `SENTINELX_WORKER_SHARED_TOKEN`, or datastore passwords retain development/placeholder strings.

**Resolution:** Replace every `CHANGE_ME_*` and default credential in your environment configuration with strong deployment secrets.
