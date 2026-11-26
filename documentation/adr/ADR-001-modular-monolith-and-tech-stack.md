# ADR-001: Modular Monolith Control Plane + Python Execution Plane + Profile-Gated Compose

- **Status:** Accepted (Phase 1)
- **Context:** SentinelX targets a 16 GB RAM Windows 11 development workstation while integrating Java enterprise/QA tools, Python security/ML ecosystems, four database engines, Kafka, and containerized security labs.

## Decision
1. **Modular Monolith Backend (`backend/`):** Keep `api-gateway`, `authentication`, and `orchestration` as cleanly separated Java packages inside one Spring Boot 3.5.16 runtime initially, with explicit boundary specifications in sibling directories for future extraction.
2. **Java 21 LTS Target:** Standardize Maven modules on Eclipse Temurin JDK 21 LTS (`--release 21`) rather than JDK 26 to guarantee bytecode and agent compatibility across Spring Boot, REST Assured, Selenium, and TestNG.
3. **Python 3.12 `uv` Workspace:** Unify `security-engine`, `ai-engine`, and `forensics-engine` under one Python 3.12 workspace so packages stay modular without duplicating `.venv` artifacts on disk/RAM.
4. **Profile-Gated Docker Compose:** Gate PostgreSQL/Redis (`core`), MongoDB (`docs`), Neo4j (`graph`), Kafka (`events`), Juice Shop/ZAP (`lab`), and Prometheus/Grafana (`monitoring`) behind Compose profiles with explicit `mem_limit` caps.
5. **Vite 6.4 + Tailwind CSS v4 (Windows Application Control Compatibility):** Pin `frontend/` to Vite `6.4.x` + Vitest `3.2.x` instead of Vite `8` because Windows 11 Application Control (`ERR_DLOPEN_FAILED`) blocks unsigned `@rolldown/binding-win32-x64-msvc` `.node` binaries and `@rolldown/binding-wasm32-wasi` cannot resolve Windows drive paths.
6. **Explicit Mockito Java Agent (`backend/pom.xml`):** Supply `byte-buddy-agent` via `-javaagent` in `maven-surefire-plugin` so JDK 21 tests never rely on dynamic self-attach.

## Consequences
- Single-command startup and low idle memory footprint (~1-2 GB during active dev instead of >8 GB).
- Clear migration path to Kubernetes microservices in Phase 14.

