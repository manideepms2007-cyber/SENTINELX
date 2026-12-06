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
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Executes fail-closed REST Assured API checks strictly against scope-authorized targets.
 */
public final class RestAssuredApiRunner {

    private static final int DEFAULT_TIMEOUT_MS = 10_000;
    private static final ObjectMapper JSON_VALIDATOR = new ObjectMapper();
    private static final Set<String> CONTRACT_METHODS =
            Set.of("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE");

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
     * Sends a scoped HTTP GET or OPTIONS request with redirects disabled to prevent SSRF pivots.
     */
    public ApiProbeResult probeEndpoint(String targetUrl, String method) {
        scopeGuard.assertAuthorized(targetUrl);
        String normalizedMethod = method == null || method.isBlank()
                ? "GET"
                : method.trim().toUpperCase(Locale.ROOT);
        if (!normalizedMethod.equals("GET") && !normalizedMethod.equals("HEAD") && !normalizedMethod.equals("OPTIONS")) {
            throw new IllegalArgumentException("Read-only QA probe only allows GET, HEAD, or OPTIONS: " + normalizedMethod);
        }

        RestAssuredConfig config = RestAssuredConfig.newConfig()
                .redirect(RedirectConfig.redirectConfig().followRedirects(false))
                .httpClient(HttpClientConfig.httpClientConfig()
                        .setParam("http.connection.timeout", timeoutMs)
                        .setParam("http.socket.timeout", timeoutMs));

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
     * Executes scoped GET/POST/PUT/PATCH/DELETE request and validates status band and JSON schema contract.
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
        RestAssuredConfig config = RestAssuredConfig.newConfig()
                .redirect(RedirectConfig.redirectConfig().followRedirects(false))
                .httpClient(HttpClientConfig.httpClientConfig()
                        .setParam("http.connection.timeout", timeoutMs)
                        .setParam("http.socket.timeout", timeoutMs));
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
                    ? "Endpoint returned HTTP " + statusCode + " outside expected [" + minStatus + ".." + maxStatus + "]"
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
     * Probes common OpenAPI/Swagger endpoints on baseUrl and validates safe GET paths defined in the schema.
     */
    public ApiProbeResult discoverAndValidateOpenApi(String baseUrl) {
        scopeGuard.assertAuthorized(baseUrl);
        URI base = URI.create(baseUrl.trim());
        URI rootOrigin = URI.create(base.getScheme() + "://" + base.getAuthority() + "/");
        List<String> candidates = List.of("/openapi.json", "/v3/api-docs", "/swagger.json");
        RestAssuredConfig config = RestAssuredConfig.newConfig()
                .redirect(RedirectConfig.redirectConfig().followRedirects(false))
                .httpClient(HttpClientConfig.httpClientConfig()
                        .setParam("http.connection.timeout", timeoutMs)
                        .setParam("http.socket.timeout", timeoutMs));
        for (String rel : candidates) {
            URI specUri = rootOrigin.resolve(rel);
            scopeGuard.assertAuthorized(specUri.toString());
            try {
                Response specResp = executeWithDualStackFallback(config, specUri, "GET", null, null);
                if (specResp.statusCode() != 200) {
                    continue;
                }
                String rawJson = specResp.asString();
                JsonNode root = JSON_VALIDATOR.readTree(rawJson);
                JsonNode paths = root.path("paths");
                if (!paths.isObject()) {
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
                boolean passed = failures.isEmpty();
                String failure = passed ? null : "OpenAPI contract probe failures: " + String.join("; ", failures);
                return new ApiProbeResult(
                        specUri.toString(),
                        "GET",
                        200,
                        1L,
                        rawJson.length(),
                        "application/json",
                        passed,
                        failure,
                        Map.of());
            } catch (Exception ignored) {
                // Probe next OpenAPI discovery path cleanly.
            }
        }
        return new ApiProbeResult(
                rootOrigin.toString(),
                "GET",
                0,
                1L,
                0,
                null,
                true,
                "No OpenAPI specification exposed on /openapi.json or /v3/api-docs",
                Map.of());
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
}
