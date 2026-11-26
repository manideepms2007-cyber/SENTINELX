# SentinelX Security & Responsible Testing Policy

## Authorized Targets Only
SentinelX includes automated security testing, API fuzzing, network port inspection, and web application assessment modules.

**Mandatory Rules:**
1. Every target host or URL MUST be registered in an explicit project allowlist (`test-data/allowlists/authorized-targets.json` and, from Phase 2 onward, database authorization records).
2. Security scans and active probes are restricted exclusively to:
   - Local loopback / Docker lab services (`localhost`, `127.0.0.1`, `juice-shop`, internal Docker bridge lab containers), or
   - Systems explicitly owned by the operator with documented authorization.
3. SentinelX MUST NOT:
   - Scan external public websites or third-party infrastructure without explicit written authorization.
   - Perform automated destructive exploitation, denial-of-service attacks, or credential theft.
   - Mutate original digital forensics evidence files.

## Reporting Security Issues
Do not open public issues with live exploits or credentials. Report security flaws responsibly via private maintainer channels.

