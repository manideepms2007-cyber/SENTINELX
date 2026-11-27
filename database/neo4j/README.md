# Neo4j Security Knowledge Graph (`database/neo4j`)

Models multi-hop relationships across applications, assets, software dependencies, vulnerabilities, and security events:
- `(:Application)-[:EXPOSES]->(:Asset)`
- `(:Asset)-[:HAS_VULNERABILITY]->(:Vulnerability)`
- `(:Application)-[:USES_DEPENDENCY]->(:Dependency)`
- `(:Dependency)-[:AFFECTED_BY]->(:Vulnerability)`
- `(:Asset)-[:EMITTED_EVENT]->(:SecurityEvent)`
- `(:SecurityEvent)-[:TARGETS_VULNERABILITY]->(:Vulnerability)`

Apply idempotent uniqueness constraints and indexes:
```powershell
Get-Content .\database\neo4j\init-constraints.cypher | docker exec -i sentinelx-neo4j cypher-shell -u neo4j -p <password>
```

