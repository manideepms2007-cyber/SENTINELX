package com.sentinelx.qa.api;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.restassured.RestAssured;
import io.restassured.config.HttpClientConfig;
import io.restassured.config.RedirectConfig;
import io.restassured.config.RestAssuredConfig;
import io.restassured.http.Header;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Executes fail-closed REST Assured API checks strictly against
 * scope-authorized targets.
 */
public final class RestAssuredApiRunner {

    private static final int DEFAULT_TIMEOUT_MS = 10_000;
    private static final ObjectMapper JSON_VALIDATOR = new ObjectMapper();
    private static final Set<String> CONTRACT_METHODS = Set.of("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH",
            "DELETE");

    private final TargetScopeGuard scopeGuard;
    private final int timeoutMs;

    public RestAssuredApiRunner(TargetScopeGuard scopeGuard) {
        this(scopeGuard, DEFAULT_TIMEOUT_MS);
    }

    public RestAssuredApiRunner(TargetScopeGuard scopeGuard, int timeoutMs) {
        this.scopeGuard = Objects.requireNonNull(scopeGuard, "scopeGuard must not be null");
        this.timeoutMs = Math.max(1_000, timeoutMs);
    }

    /**
     * Sends a scoped HTTP GET or OPTIONS request with redirects disabled to prevent
     * SSRF pivots.
     */
    public ApiProbeResult probeEndpoint(String targetUrl, String method) {
        scopeGuard.assertAuthorized(targetUrl);
        String normalizedMethod = method == null || method.isBlank()
                ? "GET"
                : method.trim().toUpperCase(Locale.ROOT);
        if (!normalizedMethod.equals("GET") && !normalizedMethod.equals("HEAD")
                && !normalizedMethod.equals("OPTIONS")) {
            throw new IllegalArgumentException(
                    "Read-only QA probe only allows GET, HEAD, or OPTIONS: " + normalizedMethod);
        }

        RestAssuredConfig config = buildRestAssuredConfig();

        long startNanos = System.nanoTime();
        URI targetUri = URI.create(targetUrl);
        try {
            Response response = executeWithDualStackFallback(config, targetUri, normalizedMethod);
            long durationMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
            int statusCode = response.statusCode();
            byte[] bodyBytes = response.asByteArray();
            Map<String, String> headers = new LinkedHashMap<>();
            for (Header header : response.headers()) {
                headers.putIfAbsent(header.getName().toLowerCase(Locale.ROOT), header.getValue());
            }
            boolean statusOk = statusCode >= 200 && statusCode < 400;
            String contentType = response.contentType();
            String jsonError = statusOk ? validateJsonPayloadIfApplicable(contentType, bodyBytes) : null;
            boolean passed = statusOk && jsonError == null;
            String failure = !statusOk
                    ? "Endpoint returned HTTP " + statusCode + " instead of 2xx/3xx"
                    : jsonError;
            return new ApiProbeResult(
                    targetUrl,
                    normalizedMethod,
                    statusCode,
                    durationMs,
                    bodyBytes == null ? 0 : bodyBytes.length,
                    contentType,
                    passed,
                    failure,
                    Map.copyOf(headers));
        } catch (Exception ex) {
            long durationMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
            return new ApiProbeResult(
                    targetUrl,
                    normalizedMethod,
                    0,
                    durationMs,
                    0,
                    null,
                    false,
                    "REST probe error: " + ScopedHttpAddressResolver.describeThrowable(ex),
                    Map.of());
        }
    }

    private RestAssuredConfig buildRestAssuredConfig() {
        Duration timeout = Duration.ofMillis(timeoutMs);
        return RestAssuredConfig.newConfig()
                .redirect(RedirectConfig.redirectConfig().followRedirects(false))
                .httpClient(HttpClientConfig.httpClientConfig()
                        .connectTimeout(timeout)
                        .readTimeout(timeout));
    }

    private static Response executeWithDualStackFallback(
            RestAssuredConfig config,
            URI targetUri,
            String method,
            String requestBodyJson,
            Map<String, String> headers) throws Exception {
        try {
            return dispatchRequest(config, targetUri, method, requestBodyJson, headers);
        } catch (Exception primaryEx) {
            if (!ScopedHttpAddressResolver.hasConnectCause(primaryEx)) {
                throw primaryEx;
            }
            for (URI alternate : ScopedHttpAddressResolver.resolveAlternateUris(targetUri)) {
                try {
                    return dispatchRequest(config, alternate, method, requestBodyJson, headers);
                } catch (Exception ignored) {
                    // Continue through resolved alternate addresses.
                }
            }
            throw primaryEx;
        }
    }

    /**
     * Executes scoped GET/POST/PUT/PATCH/DELETE request and validates status band
     * and JSON schema contract.
     */
    public ApiProbeResult probeWithContract(
            String targetUrl,
            String method,
            String requestBodyJson,
            Map<String, String> headers,
            ApiSchemaSpec schema) {
        scopeGuard.assertAuthorized(targetUrl);
        String normalizedMethod = method == null || method.isBlank()
                ? "GET"
                : method.trim().toUpperCase(Locale.ROOT);
        if (!CONTRACT_METHODS.contains(normalizedMethod)) {
            throw new IllegalArgumentException("Unsupported HTTP method for contract probe: " + normalizedMethod);
        }
        RestAssuredConfig config = buildRestAssuredConfig();
        long startNanos = System.nanoTime();
        URI targetUri = URI.create(targetUrl);
        try {
            Response response = executeWithDualStackFallback(
                    config, targetUri, normalizedMethod, requestBodyJson, headers);
            long durationMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
            int statusCode = response.statusCode();
            byte[] bodyBytes = response.asByteArray();
            Map<String, String> respHeaders = new LinkedHashMap<>();
            for (Header header : response.headers()) {
                respHeaders.putIfAbsent(header.getName().toLowerCase(Locale.ROOT), header.getValue());
            }
            int minStatus = schema != null ? schema.expectedStatusMin() : 200;
            int maxStatus = schema != null ? schema.expectedStatusMax() : 399;
            boolean statusOk = statusCode >= minStatus && statusCode <= maxStatus;
            String contentType = response.contentType();
            String contractError = statusOk ? validateContract(contentType, bodyBytes, schema) : null;
            boolean passed = statusOk && contractError == null;
            String failure = !statusOk
                    ? "Endpoint returned HTTP " + statusCode + " outside expected [" + minStatus + ".." + maxStatus
                            + "]"
                    : contractError;
            return new ApiProbeResult(
                    targetUrl,
                    normalizedMethod,
                    statusCode,
                    durationMs,
                    bodyBytes == null ? 0 : bodyBytes.length,
                    contentType,
                    passed,
                    failure,
                    Map.copyOf(respHeaders));
        } catch (Exception ex) {
            long durationMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
            return new ApiProbeResult(
                    targetUrl,
                    normalizedMethod,
                    0,
                    durationMs,
                    0,
                    null,
                    false,
                    "REST contract probe error: " + ScopedHttpAddressResolver.describeThrowable(ex),
                    Map.of());
        }
    }

    /**
     * Probes common OpenAPI/Swagger endpoints on baseUrl and validates safe GET
     * paths defined in the schema.
     */
    public ApiProbeResult discoverAndValidateOpenApi(String baseUrl) {
        scopeGuard.assertAuthorized(baseUrl);
        long startNanos = System.nanoTime();
        URI base = URI.create(baseUrl.trim());
        URI rootOrigin = URI.create(base.getScheme() + "://" + base.getAuthority() + "/");
        List<String> candidates = List.of("/openapi.json", "/v3/api-docs", "/swagger.json");
        RestAssuredConfig config = buildRestAssuredConfig();
        List<String> probeErrors = new ArrayList<>();
        int lastObservedStatus = 0;
        for (String rel : candidates) {
            URI specUri = rootOrigin.resolve(rel);
            scopeGuard.assertAuthorized(specUri.toString());
            try {
                Response specResp = executeWithDualStackFallback(config, specUri, "GET", null, null);
                int status = specResp.statusCode();
                lastObservedStatus = status;
                if (status != 200) {
                    probeErrors.add(rel + " -> HTTP " + status);
                    continue;
                }
                String rawJson = specResp.asString();
                JsonNode root = JSON_VALIDATOR.readTree(rawJson);
                JsonNode paths = root.path("paths");
                if (!paths.isObject()) {
                    probeErrors.add(rel + " -> missing paths object");
                    continue;
                }
                List<String> failures = new ArrayList<>();
                int tested = 0;
                Iterator<String> fieldNames = paths.fieldNames();
                while (fieldNames.hasNext() && tested < 5) {
                    String pathKey = fieldNames.next();
                    if (pathKey.contains("{") || !paths.path(pathKey).has("get")) {
                        continue;
                    }
                    URI opUri = rootOrigin.resolve(pathKey);
                    scopeGuard.assertAuthorized(opUri.toString());
                    ApiProbeResult opResult = probeEndpoint(opUri.toString(), "GET");
                    tested++;
                    if (!opResult.passed()) {
                        failures.add(pathKey + " -> HTTP " + opResult.statusCode());
                    }
                }
                long durationMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
                boolean passed = failures.isEmpty() && tested > 0;
                String failure = !failures.isEmpty()
                        ? "OpenAPI contract probe failures: " + String.join("; ", failures)
                        : (tested == 0 ? "OpenAPI specification declared zero testable GET operations" : null);
                return new ApiProbeResult(
                        specUri.toString(),
                        "GET",
                        200,
                        durationMs,
                        rawJson.length(),
                        "application/json",
                        passed,
                        failure,
                        Map.of());
            } catch (Exception ex) {
                probeErrors.add(rel + " -> " + ScopedHttpAddressResolver.describeThrowable(ex));
            }
        }
        long durationMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
        return new ApiProbeResult(
                rootOrigin.toString(),
                "GET",
                lastObservedStatus,
                durationMs,
                0,
                null,
                false,
                "No OpenAPI specification found or target unreachable: " + String.join("; ", probeErrors),
                Map.of());
    }

    /**
     * Discovers (or uses explicit) OpenAPI 3.x / Swagger 2.0 specification,
     * validates schemas, and runs safe mutations.
     */
    public ApiContractMutationReport validateOpenApiContractAndMutations(
            String baseUrl,
            String explicitSpecUrlOrJson,
            boolean runMutations) {
        scopeGuard.assertAuthorized(baseUrl);
        long startNanos = System.nanoTime();
        URI rootOrigin = URI.create(baseUrl.trim()).resolve("/");
        RestAssuredConfig config = buildRestAssuredConfig();
        String resolvedSpecUrl = null;
        String rawSpecJson = null;
        List<String> discoveryErrors = new ArrayList<>();

        if (explicitSpecUrlOrJson != null && !explicitSpecUrlOrJson.isBlank()) {
            String trimmed = explicitSpecUrlOrJson.trim();
            if (trimmed.startsWith("{")) {
                resolvedSpecUrl = baseUrl + "#inline-spec";
                rawSpecJson = trimmed;
            } else {
                URI explicitUri = trimmed.contains("://") ? URI.create(trimmed) : rootOrigin.resolve(trimmed);
                scopeGuard.assertAuthorized(explicitUri.toString());
                try {
                    Response resp = executeWithDualStackFallback(config, explicitUri, "GET", null, Map.of());
                    if (resp.statusCode() >= 200 && resp.statusCode() < 300) {
                        resolvedSpecUrl = explicitUri.toString();
                        rawSpecJson = new String(resp.asByteArray(), StandardCharsets.UTF_8);
                    } else {
                        discoveryErrors.add(explicitUri + " -> HTTP " + resp.statusCode());
                    }
                } catch (Exception ex) {
                    discoveryErrors.add(explicitUri + " -> " + ScopedHttpAddressResolver.describeThrowable(ex));
                }
            }
        }

        if (rawSpecJson == null && (explicitSpecUrlOrJson == null || explicitSpecUrlOrJson.isBlank())) {
            for (String candidatePath : List.of("/openapi.json", "/v3/api-docs", "/swagger.json")) {
                URI specUri = rootOrigin.resolve(candidatePath);
                scopeGuard.assertAuthorized(specUri.toString());
                try {
                    Response resp = executeWithDualStackFallback(config, specUri, "GET", null, Map.of());
                    if (resp.statusCode() >= 200 && resp.statusCode() < 300) {
                        String body = new String(resp.asByteArray(), StandardCharsets.UTF_8);
                        if (body.contains("\"paths\"")) {
                            resolvedSpecUrl = specUri.toString();
                            rawSpecJson = body;
                            break;
                        }
                        discoveryErrors.add(candidatePath + " -> non-OpenAPI 2xx payload");
                    } else {
                        discoveryErrors.add(candidatePath + " -> HTTP " + resp.statusCode());
                    }
                } catch (Exception ex) {
                    discoveryErrors.add(candidatePath + " -> " + ScopedHttpAddressResolver.describeThrowable(ex));
                }
            }
        }

        if (rawSpecJson == null || rawSpecJson.isBlank()) {
            long durationMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
            String detail = discoveryErrors.isEmpty()
                    ? "No OpenAPI specification exposed on /openapi.json, /v3/api-docs, or /swagger.json"
                    : "OpenAPI specification unavailable: " + String.join("; ", discoveryErrors);
            return new ApiContractMutationReport(
                    rootOrigin.toString(),
                    "NONE",
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    durationMs,
                    false,
                    List.of(),
                    List.of(),
                    List.of(),
                    detail);
        }

        ApiMutationEngine mutationEngine = new ApiMutationEngine(scopeGuard, timeoutMs);
        return mutationEngine.validateAndMutate(baseUrl, resolvedSpecUrl, rawSpecJson, runMutations);
    }

    private static Response executeWithDualStackFallback(
            RestAssuredConfig config,
            URI targetUri,
            String method) throws Exception {
        return executeWithDualStackFallback(config, targetUri, method, null, null);
    }

    private static Response dispatchRequest(
            RestAssuredConfig config,
            URI uri,
            String method,
            String requestBodyJson,
            Map<String, String> headers) {
        RequestSpecification spec = RestAssured.given().config(config);
        if (headers != null && !headers.isEmpty()) {
            spec = spec.headers(headers);
        }
        if (requestBodyJson != null && !requestBodyJson.isEmpty()) {
            spec = spec.contentType("application/json").body(requestBodyJson);
        }
        return switch (method) {
            case "HEAD" -> spec.when().head(uri);
            case "OPTIONS" -> spec.when().options(uri);
            case "POST" -> spec.when().post(uri);
            case "PUT" -> spec.when().put(uri);
            case "PATCH" -> spec.when().patch(uri);
            case "DELETE" -> spec.when().delete(uri);
            default -> spec.when().get(uri);
        };
    }

    private static String validateContract(String contentType, byte[] bodyBytes, ApiSchemaSpec schema) {
        if (schema == null) {
            return validateJsonPayloadIfApplicable(contentType, bodyBytes);
        }
        String text = bodyBytes == null ? "" : new String(bodyBytes, StandardCharsets.UTF_8).trim();
        if (text.isEmpty()) {
            return schema.requiredFields() == null || schema.requiredFields().isEmpty()
                    ? null
                    : "Contract requires JSON fields but response body was empty";
        }
        JsonNode root;
        try {
            root = JSON_VALIDATOR.readTree(text);
        } catch (JsonProcessingException ex) {
            return "Contract validation failed: response body is not valid JSON";
        }
        JsonNode targetObj = root.isArray() && !root.isEmpty() ? root.get(0) : root;
        if (schema.requiredFields() != null) {
            for (String required : schema.requiredFields()) {
                if (!targetObj.has(required) || targetObj.get(required).isNull()) {
                    return "Missing required JSON field: " + required;
                }
            }
        }
        if (schema.fieldTypes() != null) {
            for (Map.Entry<String, String> entry : schema.fieldTypes().entrySet()) {
                JsonNode val = targetObj.get(entry.getKey());
                if (val == null || val.isNull()) {
                    continue;
                }
                if (!matchesExpectedType(val, entry.getValue())) {
                    return "JSON field '" + entry.getKey() + "' expected type " + entry.getValue();
                }
            }
        }
        if (schema.requiredEnums() != null) {
            for (Map.Entry<String, List<String>> entry : schema.requiredEnums().entrySet()) {
                JsonNode val = targetObj.get(entry.getKey());
                if (val == null || val.isNull() || !entry.getValue().contains(val.asText())) {
                    return "JSON field '" + entry.getKey() + "' value outside allowed enum " + entry.getValue();
                }
            }
        }
        return null;
    }

    private static boolean matchesExpectedType(JsonNode node, String expectedType) {
        if (expectedType == null) {
            return true;
        }
        return switch (expectedType.trim().toLowerCase(Locale.ROOT)) {
            case "string" -> node.isTextual();
            case "integer", "int" -> node.isIntegralNumber();
            case "number", "float", "double" -> node.isNumber();
            case "boolean", "bool" -> node.isBoolean();
            case "array" -> node.isArray();
            case "object" -> node.isObject();
            default -> true;
        };
    }

    private static String validateJsonPayloadIfApplicable(String contentType, byte[] bodyBytes) {
        if (contentType == null || !contentType.toLowerCase(Locale.ROOT).contains("application/json")) {
            return null;
        }
        if (bodyBytes == null || bodyBytes.length == 0) {
            return null;
        }
        String text = new String(bodyBytes, StandardCharsets.UTF_8).trim();
        if (text.isEmpty()) {
            return null;
        }
        try {
            JSON_VALIDATOR.readTree(text);
            return null;
        } catch (JsonProcessingException ex) {
            return "Response declared application/json but payload is malformed JSON";
        }
    }

    /**
     * Executes non-destructive boundary query, unsupported media-type, and
     * malformed JSON resilience probes.
     */
    public ApiNegativeProbeReport runNegativeAndBoundaryProbes(String baseUrl, List<String> paths) {
        scopeGuard.assertAuthorized(baseUrl);
        long startNanos = System.nanoTime();
        URI base = URI.create(baseUrl.trim());
        URI targetBase = (paths != null && !paths.isEmpty() && paths.getFirst() != null && !paths.getFirst().isBlank())
                ? base.resolve(paths.getFirst().trim())
                : base;
        scopeGuard.assertAuthorized(targetBase.toString());

        RestAssuredConfig config = buildRestAssuredConfig();
        List<String> findings = new ArrayList<>();
        int executed = 0;
        int unhandled5xx = 0;
        int traceDisclosures = 0;

        String separator = targetBase.getQuery() == null ? "?" : "&";
        URI boundaryUri = URI.create(targetBase + separator + "limit=-1&page=999999");
        scopeGuard.assertAuthorized(boundaryUri.toString());
        Response boundaryResp = executeNegativeStep(config, boundaryUri, "GET", null, Map.of());
        if (boundaryResp != null) {
            executed++;
            int code = boundaryResp.statusCode();
            String body = safeLowerBody(boundaryResp);
            if (code >= 500) {
                unhandled5xx++;
                findings.add("Boundary query probe (" + boundaryUri + ") returned HTTP " + code);
            }
            if (containsExceptionSignature(body)) {
                traceDisclosures++;
                findings.add("Boundary query probe exposed server exception trace on " + boundaryUri);
            }
        }

        Response malformedResp = executeNegativeStep(
                config,
                targetBase,
                "POST",
                "{invalid_json_boundary",
                Map.of("Accept", "application/json"));
        if (malformedResp != null) {
            executed++;
            int code = malformedResp.statusCode();
            String body = safeLowerBody(malformedResp);
            if (code >= 500) {
                unhandled5xx++;
                findings.add("Malformed JSON POST probe returned unhandled HTTP " + code);
            }
            if (containsExceptionSignature(body)) {
                traceDisclosures++;
                findings.add("Malformed JSON POST probe leaked stack trace details");
            }
        }

        Response mediaTypeResp = executeNegativeStep(
                config,
                targetBase,
                "GET",
                null,
                Map.of("Accept", "application/x-sentinelx-invalid"));
        if (mediaTypeResp != null) {
            executed++;
            int code = mediaTypeResp.statusCode();
            if (code >= 500) {
                unhandled5xx++;
                findings.add("Unsupported Accept header probe triggered HTTP " + code);
            }
        }

        long durationMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
        boolean passed = executed > 0 && unhandled5xx == 0 && traceDisclosures == 0;
        String summary;
        if (executed == 0) {
            summary = "Boundary/negative probes failed to execute: target unreachable or request errors";
        } else if (passed) {
            summary = "Executed " + executed + " boundary/negative API resilience probe(s) cleanly";
        } else {
            summary = String.join("; ", findings);
        }
        return new ApiNegativeProbeReport(
                targetBase.toString(),
                executed,
                unhandled5xx,
                traceDisclosures,
                durationMs,
                passed,
                List.copyOf(findings),
                summary);
    }

    private static Response executeNegativeStep(
            RestAssuredConfig config,
            URI uri,
            String method,
            String rawBody,
            Map<String, String> headers) {
        try {
            return executeWithDualStackFallback(config, uri, method, rawBody, headers);
        } catch (Exception ex) {
            return null;
        }
    }

    private static String safeLowerBody(Response resp) {
        byte[] bytes = resp.asByteArray();
        if (bytes == null || bytes.length == 0) {
            return "";
        }
        return new String(bytes, StandardCharsets.UTF_8).toLowerCase(Locale.ROOT);
    }

    private static boolean containsExceptionSignature(String lowerBody) {
        return lowerBody.contains("nullpointerexception")
                || lowerBody.contains("traceback (most recent call last)")
                || lowerBody.contains("sqlsyntaxerrorexception")
                || lowerBody.contains("at org.springframework.");
    }
}
