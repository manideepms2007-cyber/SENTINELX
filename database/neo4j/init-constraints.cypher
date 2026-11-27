// =============================================================================
// SENTINELX - Neo4j Constraints & Indexes (Graph Database Schema)
// Models: Applications, Assets, Vulnerabilities, Dependencies, SecurityEvents
// =============================================================================

CREATE CONSTRAINT app_project_key_unique IF NOT EXISTS
FOR (a:Application) REQUIRE a.projectKey IS UNIQUE;

CREATE CONSTRAINT asset_key_unique IF NOT EXISTS
FOR (s:Asset) REQUIRE s.assetKey IS UNIQUE;

CREATE CONSTRAINT vuln_fingerprint_unique IF NOT EXISTS
FOR (v:Vulnerability) REQUIRE v.fingerprint IS UNIQUE;

CREATE CONSTRAINT dependency_purl_unique IF NOT EXISTS
FOR (d:Dependency) REQUIRE d.purl IS UNIQUE;

CREATE CONSTRAINT security_event_id_unique IF NOT EXISTS
FOR (e:SecurityEvent) REQUIRE e.eventId IS UNIQUE;

CREATE INDEX vuln_severity_idx IF NOT EXISTS
FOR (v:Vulnerability) ON (v.severity);

CREATE INDEX asset_authorized_idx IF NOT EXISTS
FOR (s:Asset) ON (s.authorized);

CREATE INDEX event_occurred_idx IF NOT EXISTS
FOR (e:SecurityEvent) ON (e.occurredAt);

