package com.sentinelx.qa.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.Test;

class OpenApiAndMutationTest {

    @Test
    void validatesRecursiveOpenApiSchemasAndExecutesSafeMutations() throws IOException {
        String openApiSpec = """
                {
                  "openapi": "3.0.3",
                  "components": {
                    "schemas": {
                      "UserRecord": {
                        "type": "object",
                        "required": ["id", "email", "age"],
                        "additionalProperties": false,
                        "properties": {
                          "id": { "type": "integer", "minimum": 1 },
                          "email": { "type": "string", "format": "email" },
                          "age": { "type": "integer", "minimum": 18, "maximum": 120 }
                        }
                      },
                      "CreateUserRequest": {
                        "type": "object",
                        "required": ["email", "age"],
                        "properties": {
                          "email": { "type": "string", "format": "email" },
                          "age": { "type": "integer", "minimum": 18 }
                        }
                      }
                    }
                  },
                  "paths": {
                    "/api/users": {
                      "get": {
                        "parameters": [
                          { "name": "limit", "in": "query", "required": false, "schema": { "type": "integer", "minimum": 1 } }
                        ],
                        "responses": {
                          "200": {
                            "description": "User",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/UserRecord" } } }
                          }
                        }
                      },
                      "post": {
                        "requestBody": {
                          "required": true,
                          "content": { "application/json": { "schema": { "$ref": "#/components/schemas/CreateUserRequest" } } }
                        },
                        "responses": {
                          "201": { "description": "Created" }
                        }
                      }
                    }
                  }
                }
                """;

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/openapi.json", exchange -> {
            byte[] out = openApiSpec.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, out.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(out);
            }
        });
        server.createContext("/api/users", exchange -> {
            byte[] bodyBytes = exchange.getRequestBody().readAllBytes();
            String method = exchange.getRequestMethod();
            String query = exchange.getRequestURI().getQuery();
            if ("GET".equals(method)) {
                int code = (query != null && query.contains("-99")) ? 400 : 200;
                // Deliberate schema drift: email fails email format!
                String json = code == 400
                        ? "{\"error\":\"invalid limit\"}"
                        : "{\"id\":7,\"email\":\"not-an-email\",\"age\":29}";
                byte[] out = json.getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(code, out.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(out);
                }
                return;
            }
            String req = new String(bodyBytes, StandardCharsets.UTF_8);
            boolean invalid = req.contains("METHOD_CONFUSION")
                    || !req.contains("email")
                    || req.contains("__sentinelxUnexpectedMutationField")
                    || req.contains("invalid_non_numeric_string")
                    || req.contains("-");
            int code = invalid ? 400 : 201;
            byte[] out = "{\"status\":\"ok\"}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(code, out.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(out);
            }
        });
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();

        try {
            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            RestAssuredApiRunner runner = new RestAssuredApiRunner(new TargetScopeGuard(Set.of("127.0.0.1")));
            ApiContractMutationReport report = runner.validateOpenApiContractAndMutations(baseUrl, null, true);

            assertEquals(2, report.endpointsDiscovered());
            assertEquals(1, report.endpointsValidated());
            assertTrue(report.schemaViolationCount() >= 1);
            assertTrue(report.violations().stream().anyMatch(v -> v.contains("invalid email format")));
            assertTrue(report.mutationsExecuted() >= 4);
            assertEquals(0, report.mutationsSurvived());
            assertEquals(100.0, report.mutationKillRatePercent());
            assertFalse(report.sampleCurlCommands().isEmpty());
            assertTrue(report.toJson().contains("mutationOutcomes"));

            // Unexposed OpenAPI spec returns passed=false and 0.0% mutation kill rate (never 100%)
            ApiContractMutationReport unexposed = runner.validateOpenApiContractAndMutations(
                    baseUrl, "/nonexistent-openapi.json", true);
            assertFalse(unexposed.passed());
            assertEquals(0, unexposed.mutationsExecuted());
            assertEquals(0.0, unexposed.mutationKillRatePercent());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void scopeGuardBlocksCgnatUlaAndObfuscatedNumericHosts() {
        TargetScopeGuard permissive = TargetScopeGuard.fromAuthorizedTargets(
                List.of("http://100.64.5.10", "http://[fd00::1]", "http://0x7f000001"));
        assertThrows(SecurityException.class, () -> permissive.assertAuthorized("http://100.64.5.10/status"));
        assertThrows(SecurityException.class, () -> permissive.assertAuthorized("http://[fd00::1]/status"));
        assertThrows(SecurityException.class, () -> permissive.assertAuthorized("http://0x7f000001/status"));
    }
}
