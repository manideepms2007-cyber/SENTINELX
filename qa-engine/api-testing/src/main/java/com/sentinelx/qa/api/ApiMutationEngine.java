package com.sentinelx.qa.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.restassured.RestAssured;
import io.restassured.config.HttpClientConfig;
import io.restassured.config.RedirectConfig;
import io.restassured.config.RestAssuredConfig;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Executes OpenAPI 3.x / Swagger 2.0 contract checks, boundary-value analysis, and safe API mutations.
 */
public final class ApiMutationEngine {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final int MAX_VALIDATED_OPS = 10;
    private static final int MAX_MUTATIONS_PER_SPEC = 12;

    private final TargetScopeGuard scopeGuard;
    private final int timeoutMs;

    public ApiMutationEngine(TargetScopeGuard scopeGuard) {
        this(scopeGuard, 8_000);
    }

    public ApiMutationEngine(TargetScopeGuard scopeGuard, int timeoutMs) {
        this.scopeGuard = Objects.requireNonNull(scopeGuard, "scopeGuard must not be null");
        this.timeoutMs = Math.max(1_000, timeoutMs);
    }

    /**
     * Validates an OpenAPI JSON specification against a live authorized baseUrl and executes safe mutations.
     */
    public ApiContractMutationReport validateAndMutate(
            String baseUrl,
            String specUrl,
            String rawSpecJson,
            boolean runMutations) {
        scopeGuard.assertAuthorized(baseUrl);
        long startNanos = System.nanoTime();
        URI origin = URI.create(baseUrl.trim());
        OpenApiContractValidator.ParsedSpec spec = OpenApiContractValidator.parse(rawSpecJson);
        RestAssuredConfig config = buildConfig();

        List<String> violations = new ArrayList<>();
        List<String> mutationOutcomes = new ArrayList<>();
        List<String> curlCommands = new ArrayList<>();
        int endpointsValidated = 0;
        int mutationsExecuted = 0;
        int mutationsKilled = 0;
        int mutationsSurvived = 0;
        int unhandled5xx = 0;

        for (OpenApiContractValidator.ParsedOperation op : spec.operations()) {
            if (endpointsValidated >= MAX_VALIDATED_OPS) {
                break;
            }
            if (!"GET".equals(op.method()) || op.path().contains("{")) {
                continue;
            }
            URI endpointUri = origin.resolve(buildPathWithSafeQuery(op));
            scopeGuard.assertAuthorized(endpointUri.toString());
            endpointsValidated++;

            Response resp = safeSend(config, endpointUri, "GET", null, Map.of("Accept", "application/json"));
            if (resp == null) {
                violations.add("GET " + op.path() + ": network timeout or unreachable");
                curlCommands.add("curl -i \"" + endpointUri + "\"");
                continue;
            }
            int code = resp.statusCode();
            if (!op.documentedSuccessCodes().contains(code) && (code < 200 || code >= 400)) {
                violations.add("GET " + op.path() + ": returned HTTP " + code
                        + " outside documented " + op.documentedSuccessCodes());
                curlCommands.add("curl -i \"" + endpointUri + "\"");
            }
            if (op.successResponseSchema() != null && code >= 200 && code < 300) {
                String bodyText = new String(resp.asByteArray(), StandardCharsets.UTF_8);
                try {
                    JsonNode bodyJson = MAPPER.readTree(bodyText);
                    List<String> schemaDiffs = OpenApiContractValidator.validateJsonAgainstSchema(
                            spec.rootNode(), op.successResponseSchema(), bodyJson);
                    for (String diff : schemaDiffs) {
                        violations.add("GET " + op.path() + " -> " + diff);
                    }
                    if (!schemaDiffs.isEmpty()) {
                        curlCommands.add("curl -s \"" + endpointUri + "\"");
                    }
                } catch (Exception ex) {
                    violations.add("GET " + op.path() + ": response is not valid JSON matching schema");
                }
            }
        }

        if (runMutations) {
            for (OpenApiContractValidator.ParsedOperation op : spec.operations()) {
                if (mutationsExecuted >= MAX_MUTATIONS_PER_SPEC) {
                    break;
                }
                if (op.path().contains("{") || "DELETE".equals(op.method())) {
                    continue;
                }
                URI endpointUri = origin.resolve(op.path());
                scopeGuard.assertAuthorized(endpointUri.toString());

                if ("GET".equals(op.method())) {
                    // Boundary-value query probes + unexpected HTTP method confusion probe
                    for (OpenApiContractValidator.ParameterRule param : op.parameters()) {
                        if (mutationsExecuted >= MAX_MUTATIONS_PER_SPEC) {
                            break;
                        }
                        if ("query".equalsIgnoreCase(param.inLocation())) {
                            String bvaVal = param.schema().path("type").asText("").contains("int")
                                    ? String.valueOf(param.schema().path("minimum").asInt(0) - 100)
                                    : "__invalid_enum_bva__";
                            URI bvaUri = URI.create(endpointUri + "?" + param.name() + "=" + bvaVal);
                            Response r = safeSend(config, bvaUri, "GET", null, Map.of());
                            if (r != null) {
                                mutationsExecuted++;
                                int sc = r.statusCode();
                                if (sc >= 500) {
                                    unhandled5xx++;
                                    mutationsSurvived++;
                                    mutationOutcomes.add("SURVIVED [HTTP " + sc + "] BVA GET " + bvaUri);
                                } else if (sc >= 400) {
                                    mutationsKilled++;
                                    mutationOutcomes.add("KILLED [HTTP " + sc + "] BVA GET " + bvaUri);
                                } else {
                                    mutationOutcomes.add("TOLERATED [HTTP " + sc + "] BVA GET " + bvaUri);
                                }
                            } else {
                                mutationOutcomes.add("ERROR [NETWORK_FAILURE] BVA GET " + bvaUri);
                            }
                        }
                    }
                    if (mutationsExecuted < MAX_MUTATIONS_PER_SPEC) {
                        Response methodConfResp = safeSend(
                                config,
                                endpointUri,
                                "POST",
                                "{\"sentinelxMutation\":\"METHOD_CONFUSION\"}",
                                Map.of("Content-Type", "application/json"));
                        if (methodConfResp != null) {
                            mutationsExecuted++;
                            int sc = methodConfResp.statusCode();
                            boolean postDocumented = spec.operations().stream()
                                    .anyMatch(other -> other.path().equals(op.path()) && "POST".equals(other.method()));
                            if (sc >= 500) {
                                unhandled5xx++;
                                mutationsSurvived++;
                                mutationOutcomes.add("SURVIVED [HTTP " + sc + "] METHOD_CONFUSION POST " + op.path());
                            } else if (sc >= 400 && sc < 500) {
                                mutationsKilled++;
                                mutationOutcomes.add("KILLED [HTTP " + sc + "] METHOD_CONFUSION POST " + op.path());
                            } else if (!postDocumented) {
                                mutationsSurvived++;
                                mutationOutcomes.add(
                                        "SURVIVED [HTTP " + sc + " accepted undocumented POST] METHOD_CONFUSION "
                                                + op.path());
                            } else {
                                mutationOutcomes.add("TOLERATED [HTTP " + sc + "] POST " + op.path());
                            }
                        } else {
                            mutationOutcomes.add("ERROR [NETWORK_FAILURE] METHOD_CONFUSION POST " + op.path());
                        }
                    }
                } else if (("POST".equals(op.method()) || "PUT".equals(op.method()) || "PATCH".equals(op.method()))
                        && op.requestSchema() != null) {
                    Map<String, ObjectNode> mutatedBodies = OpenApiContractValidator.generateSchemaMutations(
                            spec.rootNode(), op.requestSchema());
                    for (Map.Entry<String, ObjectNode> mut : mutatedBodies.entrySet()) {
                        if (mutationsExecuted >= MAX_MUTATIONS_PER_SPEC) {
                            break;
                        }
                        String rawJson = mut.getValue().toString();
                        Response r = safeSend(
                                config,
                                endpointUri,
                                op.method(),
                                rawJson,
                                Map.of("Content-Type", "application/json"));
                        if (r != null) {
                            mutationsExecuted++;
                            int sc = r.statusCode();
                            if (sc >= 500) {
                                unhandled5xx++;
                                mutationsSurvived++;
                                mutationOutcomes.add("SURVIVED [HTTP " + sc + "] "
                                        + mut.getKey() + " on " + op.method() + " " + op.path());
                                curlCommands.add("curl -X " + op.method() + " -H \"Content-Type: application/json\" -d '"
                                        + rawJson + "' \"" + endpointUri + "\"");
                            } else if (sc >= 400 && sc < 500) {
                                mutationsKilled++;
                                mutationOutcomes.add("KILLED [HTTP " + sc + "] "
                                        + mut.getKey() + " on " + op.method() + " " + op.path());
                            } else {
                                mutationsSurvived++;
                                mutationOutcomes.add("SURVIVED [HTTP " + sc + " accepted invalid payload] "
                                        + mut.getKey() + " on " + op.method() + " " + op.path());
                                curlCommands.add("curl -X " + op.method() + " -H \"Content-Type: application/json\" -d '"
                                        + rawJson + "' \"" + endpointUri + "\"");
                            }
                        }
                    }
                }
            }
        }

        long durationMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
        boolean passed = !spec.operations().isEmpty()
                && violations.isEmpty()
                && unhandled5xx == 0
                && mutationsSurvived == 0
                && (!runMutations || mutationsExecuted > 0);
        String summary = String.format(
                Locale.ROOT,
                "Validated %d/%d OpenAPI endpoints (%d schema violations); %d safe mutations (%d killed, %d survived)",
                endpointsValidated,
                spec.operations().size(),
                violations.size(),
                mutationsExecuted,
                mutationsKilled,
                mutationsSurvived);

        return new ApiContractMutationReport(
                specUrl,
                spec.version(),
                spec.operations().size(),
                endpointsValidated,
                violations.size(),
                mutationsExecuted,
                mutationsKilled,
                mutationsSurvived,
                unhandled5xx,
                durationMs,
                passed,
                List.copyOf(violations),
                List.copyOf(mutationOutcomes),
                List.copyOf(curlCommands),
                summary);
    }

    private static String buildPathWithSafeQuery(OpenApiContractValidator.ParsedOperation op) {
        StringBuilder q = new StringBuilder();
        for (OpenApiContractValidator.ParameterRule p : op.parameters()) {
            if ("query".equalsIgnoreCase(p.inLocation()) && p.required()) {
                q.append(q.isEmpty() ? "?" : "&").append(p.name()).append("=1");
            }
        }
        return op.path() + q;
    }

    private RestAssuredConfig buildConfig() {
        Duration timeout = Duration.ofMillis(timeoutMs);
        return RestAssuredConfig.newConfig()
                .redirect(RedirectConfig.redirectConfig().followRedirects(false))
                .httpClient(HttpClientConfig.httpClientConfig()
                        .connectTimeout(timeout)
                        .readTimeout(timeout));
    }

    private Response safeSend(
            RestAssuredConfig config,
            URI uri,
            String method,
            String bodyJson,
            Map<String, String> headers) {
        try {
            RequestSpecification spec = RestAssured.given().config(config);
            if (headers != null && !headers.isEmpty()) {
                spec = spec.headers(headers);
            }
            if (bodyJson != null) {
                spec = spec.body(bodyJson);
            }
            return switch (method) {
                case "POST" -> spec.when().post(uri);
                case "PUT" -> spec.when().put(uri);
                case "PATCH" -> spec.when().patch(uri);
                default -> spec.when().get(uri);
            };
        } catch (Exception ex) {
            return null;
        }
    }
}
