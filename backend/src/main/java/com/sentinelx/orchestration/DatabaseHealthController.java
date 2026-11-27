package com.sentinelx.orchestration;

import com.sentinelx.common.ApiResponse;
import java.util.LinkedHashMap;
import java.util.Map;
import org.bson.Document;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.neo4j.core.Neo4jClient;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Safely inspects connectivity across SentinelX's four polyglot database engines.
 */
@RestController
@RequestMapping("/api/v1/system/databases")
public class DatabaseHealthController {

    private final JdbcTemplate jdbcTemplate;
    private final RedisConnectionFactory redisConnectionFactory;
    private final MongoTemplate mongoTemplate;
    private final Neo4jClient neo4jClient;

    public DatabaseHealthController(
            JdbcTemplate jdbcTemplate,
            RedisConnectionFactory redisConnectionFactory,
            MongoTemplate mongoTemplate,
            Neo4jClient neo4jClient) {
        this.jdbcTemplate = jdbcTemplate;
        this.redisConnectionFactory = redisConnectionFactory;
        this.mongoTemplate = mongoTemplate;
        this.neo4jClient = neo4jClient;
    }

    @GetMapping("/health")
    public ApiResponse<Map<String, String>> checkDatabases() {
        Map<String, String> status = new LinkedHashMap<>();
        status.put("postgresql", probePostgres());
        status.put("redis", probeRedis());
        status.put("mongodb", probeMongo());
        status.put("neo4j", probeNeo4j());
        return ApiResponse.ok(status);
    }

    private String probePostgres() {
        try {
            Integer result = jdbcTemplate.queryForObject("SELECT 1", Integer.class);
            return (result != null && result == 1) ? "UP" : "DOWN";
        } catch (Exception ex) {
            return "UNAVAILABLE";
        }
    }

    private String probeRedis() {
        try (var connection = redisConnectionFactory.getConnection()) {
            String pong = connection.ping();
            return "PONG".equalsIgnoreCase(pong) ? "UP" : "DOWN";
        } catch (Exception ex) {
            return "UNAVAILABLE";
        }
    }

    private String probeMongo() {
        try {
            Document res = mongoTemplate.executeCommand(new Document("ping", 1));
            Number ok = res.get("ok", Number.class);
            return (ok != null && ok.intValue() == 1) ? "UP" : "DOWN";
        } catch (Exception ex) {
            return "UNAVAILABLE";
        }
    }

    private String probeNeo4j() {
        try {
            Integer val = neo4jClient.query("RETURN 1 AS ok")
                    .fetchAs(Integer.class)
                    .one()
                    .orElse(0);
            return val == 1 ? "UP" : "DOWN";
        } catch (Exception ex) {
            return "UNAVAILABLE";
        }
    }
}

