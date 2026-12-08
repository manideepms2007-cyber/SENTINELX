# 07. Docker Deployment Guide

SENTINELX uses profile-gated Docker Compose (`docker-compose.yml`) for local polyglot datastores, test labs, and observability, alongside hardened multi-stage non-root Dockerfiles under `infrastructure/docker/`.

---

## Docker Compose Profiles (`docker-compose.yml`)

All ports bind strictly to `127.0.0.1` by default, with memory caps designed to run comfortably on a 16 GB RAM workstation.

| Profile | Services Included | Containers | Default Host Ports (`127.0.0.1`) |
|---|---|---|---|
| `core` | PostgreSQL 17, Redis 7 | `sentinelx-postgres`, `sentinelx-redis` | `5432` (Postgres), `6379` (Redis) |
| `docs` | MongoDB 7 | `sentinelx-mongodb` | `27017` (MongoDB) |
| `graph` | Neo4j 5 Community | `sentinelx-neo4j` | `7474` (HTTP), `7687` (Bolt) |
| `events` | Apache Kafka 4.0 KRaft | `sentinelx-kafka` | `9092` (Kafka) |
| `lab` | OWASP Juice Shop + OWASP ZAP Daemon | `sentinelx-juice-shop`, `sentinelx-zap` | `3001` (Juice Shop), `8090` (ZAP) |
| `monitoring` | Prometheus v2.55.1 + Grafana 11.3 | `sentinelx-prometheus`, `sentinelx-grafana` | `9090` (Prometheus), `3000` (Grafana) |
| `qa-runner` | Hardened Non-Root Browser & API Sandbox | `sentinelx-qa-runner` | Outbound only on `sentinelx-lab-net` (optional `user 10001`) |

### Network Isolation
- Core datastores (`postgres`, `redis`, `mongodb`, `neo4j`, `kafka`, `prometheus`, `grafana`) communicate on `sentinelx-net`.
- Intentionally vulnerable test targets (`juice-shop`, `owasp-zap`) are isolated on `sentinelx-lab-net` with **no route** to core datastores.
- Redis enforces `--maxmemory-policy noeviction` so JWT revocations and scope allowlists remain deterministic.

### Starting and Stopping Profiles

**Windows (PowerShell 5.1):**

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\dev-up.ps1 -Profiles core,docs,graph
powershell -ExecutionPolicy Bypass -File .\database\init-all.ps1
# Shutdown without deleting volumes:
powershell -ExecutionPolicy Bypass -File .\scripts\dev-down.ps1
```

**Linux / macOS:**

```bash
./scripts/dev-up.sh core docs graph
./scripts/dev-down.sh
```

---

## Hardened Service Dockerfiles (`infrastructure/docker/`)

All service images drop root privileges and run under dedicated UID `10001` (or unprivileged Nginx UID for the SPA):

| Dockerfile | Base / Runtime | Non-Root Execution | Exposed Port & Healthcheck |
|---|---|---|---|
| `infrastructure/docker/backend.Dockerfile` | Multi-stage Maven + Temurin 21 JRE Jammy | `USER 10001:10001` | `8080` (`GET /actuator/health`) |
| `infrastructure/docker/security-worker.Dockerfile` | `python:3.12-slim` + `uvicorn` | `USER 10001:10001` | `8000` (`GET /health`) |
| `infrastructure/docker/qa-runner.Dockerfile` | `mcr.microsoft.com/playwright/python` + Temurin 21 JRE | `USER 10001:10001` | Ephemeral non-root container (`cap-drop ALL`, `read-only`) |
| `infrastructure/docker/frontend.Dockerfile` | Node 22 build -> `nginxinc/nginx-unprivileged:1.27-alpine` | Unprivileged Nginx | `8080` (`GET /`) |

### Building Individual Images

```powershell
docker build -f infrastructure/docker/backend.Dockerfile -t sentinelx/backend:latest .
docker build -f infrastructure/docker/security-worker.Dockerfile -t sentinelx/security-worker:latest .
docker build -f infrastructure/docker/qa-runner.Dockerfile -t sentinelx/qa-runner:latest .
docker build -f infrastructure/docker/frontend.Dockerfile -t sentinelx/frontend:latest .
```

### Launching a Self-Hosted Runner Agent

Register an agent in **Targets -> Self-Hosted Runner Agents**, copy its one-time `sx_agent_*` token, and run:

```powershell
uv run --no-sync python -m sentinelx_security.agent_runner --server http://localhost:8080 --agent-key runner-local-01 --token sx_agent_...
```

Verify Docker Compose configuration syntax without starting containers:

```powershell
docker compose config --quiet
```
