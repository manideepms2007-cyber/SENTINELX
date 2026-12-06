# 05. Configuration Guide

All local and deployment settings are driven through environment variables loaded into the backend (`backend/src/main/resources/application.yml`), Python worker (`security-engine`), and Docker Compose (`docker-compose.yml`).

> **Quick Setup:** Copy `.env.example` to `.env` before starting services or running integration suites. Never commit `.env` to Git.

---

## Core Platform & Security Settings

| Variable | Default (`.env.example` / `application.yml`) | Description |
|---|---|---|
| `SENTINELX_ENV` | `development` | Runtime mode (`development`, `staging`, `production`). Non-development modes enforce `ProductionSecurityValidator` on startup. |
| `SENTINELX_AUTHORIZED_SCOPE_STRICT` | `true` | Enables fail-closed target scope validation across Control Plane and Worker calls. |
| `SENTINELX_WORKER_SHARED_TOKEN` | `sentinelx-local-worker-dev-token` (override in `.env`) | Shared HMAC token sent in `X-SentinelX-Worker-Token` from Spring Boot to Python FastAPI worker. |
| `SCAN_PROFILE` | `safe` | Default scan aggressiveness (`passive`, `safe`, `standard`). |
| `QA_HEADLESS` | `true` | Runs browser QA probes headlessly. |
| `QA_TARGET_BASE_URL` | `http://localhost:3001` | Default local authorized lab URL for smoke testing. |

---

## Service Networking & Ports

| Variable | Default | Service |
|---|---|---|
| `BACKEND_PORT` | `8080` | Spring Boot Control Plane HTTP port |
| `CORS_ALLOWED_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Allowed frontend SPA origins |
| `PYTHON_WORKER_HOST` | `127.0.0.1` | FastAPI Worker bind host |
| `PYTHON_WORKER_PORT` | `8000` | FastAPI Worker HTTP port |
| `BACKEND_INTERNAL_URL` | `http://localhost:8080` | Control Plane callback base URL used by workers/scripts |
| `VITE_API_BASE_URL` | `http://localhost:8080` | Frontend Vite API base URL (all worker/AI calls proxy through Control Plane) |
| `ZAP_BASE_URL` | *(empty — built-in DAST active)* | Optional OWASP ZAP daemon URL (`http://127.0.0.1:8090` when `lab` profile is active) |
| `ZAP_API_KEY` | `CHANGE_ME_ZAP_API_KEY` | OWASP ZAP daemon API key |
| `JUICE_SHOP_PORT` | `3001` | Local Juice Shop lab port |

---

## Authentication & JWT

| Variable | Default | Description |
|---|---|---|
| `JWT_ISSUER` | `sentinelx-control-plane` | Token `iss` claim |
| `JWT_SECRET` | *(must be >= 32 chars; non-default required outside `development`)* | HS256 signing secret |
| `JWT_ACCESS_EXPIRATION_SECONDS` | `900` | Access token TTL (`15m`) |
| `JWT_REFRESH_EXPIRATION_SECONDS` | `604800` | Refresh token TTL (`7d`) |

---

## Polyglot Datastores

| Variable Group | Defaults | Notes |
|---|---|---|
| PostgreSQL (`core`) | `POSTGRES_HOST=127.0.0.1`, `POSTGRES_PORT=5432`, `POSTGRES_DB=sentinelx`, `POSTGRES_USER=sentinelx_app` | Override `POSTGRES_PORT` (e.g., `5433`) if host port `5432` is already in use. |
| Redis (`core`) | `REDIS_HOST=127.0.0.1`, `REDIS_PORT=6379`, `REDIS_PASSWORD=...` | Runs with `--maxmemory-policy noeviction` so JWT revocations and allowlists are not evicted. |
| MongoDB (`docs`) | `MONGO_HOST=127.0.0.1`, `MONGO_PORT=27017`, `MONGO_DB=sentinelx_evidence` | Requires root credentials (`MONGO_INITDB_ROOT_USERNAME` / `MONGO_INITDB_ROOT_PASSWORD`). |
| Neo4j (`graph`) | `NEO4J_HOST=127.0.0.1`, `NEO4J_HTTP_PORT=7474`, `NEO4J_BOLT_PORT=7687`, `NEO4J_USER=neo4j` | Override HTTP/Bolt ports (e.g., `7475`/`7688`) if another Neo4j instance runs locally. |
| Kafka (`events`) | `KAFKA_PORT=9092`, `KAFKA_BOOTSTRAP_SERVERS=localhost:9092` | Optional KRaft event profile. |
| Monitoring (`monitoring`) | `PROMETHEUS_PORT=9090`, `GRAFANA_PORT=3000`, `GRAFANA_ADMIN_USER=admin` | Prometheus scrapes Spring Boot `/actuator/prometheus`. |

---

## Production Hardening Checklist

When setting `SENTINELX_ENV=production` or `staging`, `ProductionSecurityValidator` rejects startup if any of the following retain development/placeholder defaults:
1. `JWT_SECRET`
2. `SENTINELX_WORKER_SHARED_TOKEN`
3. `POSTGRES_PASSWORD`, `REDIS_PASSWORD`, `NEO4J_PASSWORD`
