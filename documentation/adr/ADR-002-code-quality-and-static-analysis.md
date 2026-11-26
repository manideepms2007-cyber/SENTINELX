# ADR-002: Code Quality, Linting, and Static Analysis Baseline

- **Status:** Accepted (Phase 1 Finalization)
- **Context:** SentinelX spans Java 21 (Control Plane + QA Engine), Python 3.12 (Security, AI, Forensics), and TypeScript/React 19 (Frontend). Before Phase 2 begins, each language stack needs deterministic linting and static checks aligned with future DevSecOps CI/CD quality gates (Phase 13).

## Decisions

### 1. Java Formatting & Static Analysis Review
Evaluated three primary options for Java 21 + Maven:
1. **Apache Maven Checkstyle Plugin (`3.6.0` + Checkstyle `10.21.4`):** Selected as the immediate non-invasive baseline (`infrastructure/quality/checkstyle.xml`) using standard 4-space Java/Spring Boot indentation, unused/star import prevention, brace checks, and line-length bounds (`130` chars).
2. **Spotless Maven Plugin (`3.12.0`):** Recommended as an optional Phase 4/13 formatting gate using Palantir Java Style (4-space) rather than Google Java Style (2-space) so existing 4-space Spring Boot sources are not churned unnecessarily.
3. **SpotBugs / Semgrep / SonarQube:** Deferred to Phases 5 & 13 where bytecode bug detection, Semgrep SAST rules, and SonarQube quality gates run inside the DevSecOps pipeline.

### 2. Python Linting & Test Client Hygiene
- Added **Ruff** (`pyproject.toml` `[tool.ruff]`) enforcing `py312` syntax, import sorting (`I`), bugbear (`B`), pycodestyle/pyflakes (`E`, `F`), and pyupgrade (`UP`) rules in milliseconds.
- Migrated `httpx` to **`httpx2`** in `dev` dependencies to resolve Starlette 1.10's `StarletteDeprecationWarning` cleanly.

### 3. Frontend React + TypeScript Linting
- Added ESLint flat config (`frontend/eslint.config.js`) with `@eslint/js`, `typescript-eslint`, `eslint-plugin-react-hooks`, and `eslint-plugin-react-refresh`.

### 4. QA Engine Logging
- Added `ch.qos.logback:logback-classic` (`1.5.34`, test scope) and `logback-test.xml` across `qa-engine` modules to replace SLF4J NOP warnings with structured execution logs.
