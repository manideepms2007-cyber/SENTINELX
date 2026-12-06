## Summary
Describe the changes introduced by this pull request and reference the relevant `ROADMAP.md` phase or issue.

## Verification Checklist
- [ ] No `.env`, credentials, private keys, or database dump artifacts committed
- [ ] `AllowlistGuard` / `TargetScopeService` / `chk_assets_auth_requires_ref` invariants preserved
- [ ] Backend: `mvn -f backend/pom.xml test checkstyle:check`
- [ ] QA Engine: `mvn -f qa-engine/pom.xml test checkstyle:check`
- [ ] Python: `uv run --no-sync python -m ruff check` and `pytest`
- [ ] Frontend: `npm test && npm run lint && npm run build`
- [ ] Updated docs (`PROJECT_STATUS.md`, `CHANGELOG.md`, `documentation/`) if behavior or contracts changed
