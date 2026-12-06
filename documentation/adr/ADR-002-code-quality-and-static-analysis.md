# ADR-002: Code Quality, Linting, and Static Analysis Baseline

- **Status:** Accepted
- **Context:** SentinelX spans Java 21 (Control Plane + QA Engine), Python 3.12 (Security, AI, Forensics), and TypeScript/React 19 (Frontend). Each language stack requires deterministic linting and static checks aligned with automated CI/CD quality gates.

## Decisions

### 1. Java Formatting & Static Analysis Review
Evaluated three primary options for Java 21 + Maven:
1. **Apache Maven Checkstyle Plugin (`3.6.0` + Checkstyle `10.21.4`):** Selected as the immediate non-invasive baseline (`infrastructure/quality/checkstyle.xml`) using standard 4-space Java/Spring Boot indentation, unused/star import prevention, brace checks, and line-length bounds (`130` chars).
2. **Spotless Maven Plugin (`3.12.0`):** Recommended optional formatting gate using Palantir Java Style (4-space) rather than Google Java Style (2-space) so existing 4-space Spring Boot sources are not churned unnecessarily.
3. **Bytecode & SAST Tooling:** Complementary Semgrep SAST analysis and build-time static gates integrated via CI pipelines.

### 2. Python Linting & Test Client Hygiene
- Added **Ruff** (`pyproject.toml` `[tool.ruff]`) enforcing `py312` syntax, import sorting (`I`), bugbear (`B`), pycodestyle/pyflakes (`E`, `F`), and pyupgrade (`UP`) rules in milliseconds.
- Migrated `httpx` to **`httpx2`** in `dev` dependencies to resolve Starlette 1.10's `StarletteDeprecationWarning` cleanly.

### 3. Frontend React + TypeScript Linting
- Added ESLint flat config (`frontend/eslint.config.js`) with `@eslint/js`, `typescript-eslint`, `eslint-plugin-react-hooks`, and `eslint-plugin-react-refresh`.

### 4. QA Engine Logging
- Added `ch.qos.logback:logback-classic` (`1.5.34`, test scope) and `logback-test.xml` across `qa-engine` modules to replace SLF4J NOP warnings with structured execution logs.
