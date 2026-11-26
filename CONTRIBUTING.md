# Contributing to SentinelX

Thank you for contributing to SentinelX. All contributions must uphold strict code quality, modular architecture, and authorized-testing safety standards.

## Development Workflow
1. Work phase-by-phase on cleanly scoped feature branches (e.g., `feat/phase-2-database`).
2. Follow SOLID principles and keep modules decoupled behind explicit interfaces.
3. Never commit secrets, `.env` files, real credentials, private keys, or sensitive evidence artifacts.
4. Run automated test suites across affected engines before committing:
   - `mvn -f backend/pom.xml test`
   - `mvn -f qa-engine/pom.xml test`
   - `uv run pytest`
   - `npm --prefix frontend test`
5. Update relevant documents in `documentation/` whenever schemas, APIs, or architecture boundaries change.

## Commit Message Convention
Use Conventional Commits:
- `feat(scope): ...`
- `fix(scope): ...`
- `docs(scope): ...`
- `test(scope): ...`
- `chore(scope): ...`

