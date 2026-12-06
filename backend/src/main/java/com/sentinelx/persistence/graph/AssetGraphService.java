package com.sentinelx.persistence.graph;

import java.util.List;
import java.util.Map;
import org.springframework.data.neo4j.core.Neo4jClient;
import org.springframework.stereotype.Service;

/**
 * Manages application, asset, dependency, vulnerability, and security event graph relationships.
 */
@Service
public class AssetGraphService {

    private final Neo4jClient neo4jClient;

    public AssetGraphService(Neo4jClient neo4jClient) {
        this.neo4jClient = neo4jClient;
    }

    public void upsertApplicationAndAsset(
            String projectKey,
            String projectName,
            String assetKey,
            String targetHost,
            boolean authorized) {
        String cypher = """
                MERGE (app:Application {projectKey: $projectKey})
                SET app.name = $projectName
                MERGE (asset:Asset {assetKey: $assetKey})
                SET asset.targetHost = $targetHost,
                    asset.authorized = $authorized
                MERGE (app)-[:EXPOSES]->(asset)
                """;
        neo4jClient.query(cypher)
                .bindAll(Map.of(
                        "projectKey", projectKey,
                        "projectName", projectName,
                        "assetKey", assetKey,
                        "targetHost", targetHost,
                        "authorized", authorized))
                .run();
    }

    public void linkAssetVulnerability(String assetKey, String fingerprint, String severity, String title) {
        String cypher = """
                MATCH (asset:Asset {assetKey: $assetKey})
                MERGE (v:Vulnerability {fingerprint: $fingerprint})
                SET v.severity = $severity,
                    v.title = $title
                MERGE (asset)-[:HAS_VULNERABILITY]->(v)
                """;
        neo4jClient.query(cypher)
                .bindAll(Map.of(
                        "assetKey", assetKey,
                        "fingerprint", fingerprint,
                        "severity", severity,
                        "title", title))
                .run();
    }

    public void linkDependencyVulnerability(
            String projectKey,
            String purl,
            String name,
            String fingerprint) {
        String cypher = """
                MATCH (app:Application {projectKey: $projectKey})
                MERGE (d:Dependency {purl: $purl})
                SET d.name = $name
                MERGE (v:Vulnerability {fingerprint: $fingerprint})
                MERGE (app)-[:USES_DEPENDENCY]->(d)
                MERGE (d)-[:AFFECTED_BY]->(v)
                """;
        neo4jClient.query(cypher)
                .bindAll(Map.of(
                        "projectKey", projectKey,
                        "purl", purl,
                        "name", name,
                        "fingerprint", fingerprint))
                .run();
    }

    public List<String> findVulnerabilityFingerprintsForProject(String projectKey) {
        String cypher = """
                MATCH (:Application {projectKey: $projectKey})-[:EXPOSES]->(:Asset)-[:HAS_VULNERABILITY]->(v:Vulnerability)
                RETURN DISTINCT v.fingerprint AS fingerprint
                """;
        return List.copyOf(neo4jClient.query(cypher)
                .bind(projectKey).to("projectKey")
                .fetchAs(String.class)
                .mappedBy((typeSystem, record) -> record.get("fingerprint").asString())
                .all());
    }

    public void deleteProjectSubgraph(String projectKey) {
        String cypher = """
                MATCH (app:Application {projectKey: $projectKey})
                OPTIONAL MATCH (app)-[:EXPOSES]->(asset:Asset)
                WITH app, collect(DISTINCT asset) AS assets
                DETACH DELETE app
                FOREACH (a IN assets | DETACH DELETE a)
                WITH 1 AS ignored
                OPTIONAL MATCH (v:Vulnerability)
                WHERE NOT ()-[:HAS_VULNERABILITY|AFFECTED_BY]->(v)
                DETACH DELETE v
                WITH 1 AS ignored2
                OPTIONAL MATCH (d:Dependency)
                WHERE NOT ()-[:USES_DEPENDENCY]->(d)
                DETACH DELETE d
                """;
        neo4jClient.query(cypher).bind(projectKey).to("projectKey").run();
    }
}

