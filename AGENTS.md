# SENTINELX Workspace Agent Instructions

For complete Windows / PowerShell 5.1 troubleshooting rules and project invariants, follow @[SENTINELX Runtime Rules](.antigravity/rules.md):

- **Missing `.env`:** Copy `.env.example` to `.env` automatically before running setup or startup commands; load `.env` into process environment variables before running Maven/Spring Boot or Python services so custom ports (`5433`, `6380`, `7475`, `7688`, `9093`) take effect.
- **Smart App Control (`os error 4551` / `Application Control policy has blocked this file`):** Never treat blocked `.venv\Scripts\*.exe` shims as missing packages. Run `python -m <module>` (e.g., `uv run --no-sync python -m pytest -v`, `uv run --no-sync python -m ruff check .`, `uv run --no-sync --directory security-engine python -m uvicorn ...`), or fall back to signed Python 3.12 (`uv python find 3.12 --no-python-downloads` or `py -3.12`) with `PYTHONPATH="security-engine\src;ai-engine\src;forensics-engine\src;.venv\Lib\site-packages"` (implemented in `scripts/run-security-engine.ps1`).
- **Docker Compose profiles (`no service selected`):** Always use `powershell -ExecutionPolicy Bypass -File .\scripts\dev-up.ps1 -Profiles ...` (normalizes comma-separated strings) or explicit `--profile <name>` flags.
- **Docker daemon offline (`error during connect` / `dockerDesktopLinuxEngine`):** Stop container commands immediately and prompt the user to start Docker Desktop.
- **Port conflicts (`port is already allocated`):** Check `docker ps` and `.env`, confirm `.env` is loaded, and avoid disturbing non-SENTINELX containers (`wallet-trace-*`).
- **Connection refused on init/Flyway:** Verify `.env` is loaded into the shell process and wait/poll container health before retrying.
- **PowerShell execution policy (`npm.ps1 cannot be loaded`):** Always use `npm.cmd` / `npx.cmd` and `powershell -ExecutionPolicy Bypass`.
