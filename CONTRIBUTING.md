# Contributing to SentinelX

Thank you for contributing to SentinelX. All contributions must uphold strict code quality, modular architecture, and authorized-testing safety standards.

## Development Workflow
1. Work phase-by-phase on cleanly scoped branches referencing an item in [ROADMAP.md](ROADMAP.md).
2. Follow SOLID principles and keep Control Plane (`backend/`), Worker (`security-engine/`, `ai-engine/`, `forensics-engine/`), QA (`qa-engine/`), and UI (`frontend/`) cleanly decoupled behind documented contracts.
3. Never commit secrets, `.env` files, real credentials, private keys, or sensitive evidence artifacts.
4. Ensure `.env` exists locally (`cp .env.example .env`) and run verification suites across affected modules before opening a PR:
   - `mvn -f backend/pom.xml test checkstyle:check`
   - `mvn -f qa-engine/pom.xml test checkstyle:check`
   - `uv run --no-sync python -m ruff check security-engine ai-engine forensics-engine`
   - `uv run --no-sync python -m pytest security-engine/tests ai-engine/tests forensics-engine/tests --ignore=security-engine/tests/test_polyglot_db_integration.py -v`
   - `npm.cmd --prefix frontend test` (and `lint` + `build`)
5. Update [PROJECT_STATUS.md](PROJECT_STATUS.md), [CHANGELOG.md](CHANGELOG.md), and `documentation/` whenever schemas, APIs, or capability status change.

## Community Standards
All contributors are expected to uphold our [Code of Conduct](CODE_OF_CONDUCT.md) and responsible testing policy in [SECURITY.md](SECURITY.md).

## Commit Message Convention
Use Conventional Commits:
- `feat(scope): ...`
- `fix(scope): ...`
- `docs(scope): ...`
- `test(scope): ...`
- `chore(scope): ...`

