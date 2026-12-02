package com.sentinelx.qa.api;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.restassured.RestAssured;
import io.restassured.config.HttpClientConfig;
import io.restassured.config.RedirectConfig;
import io.restassured.config.RestAssuredConfig;
import io.restassured.http.Header;
import io.restassured.response.Response;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Executes fail-closed REST Assured API checks strictly against scope-authorized targets.
 */
public final class RestAssuredApiRunner {

    private static final int DEFAULT_TIMEOUT_MS = 10_000;
    private static final ObjectMapper JSON_VALIDATOR = new ObjectMapper();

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
        } catch (RuntimeException ex) {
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
            String method) {
        try {
            return dispatchRequest(config, targetUri, method);
        } catch (RuntimeException primaryEx) {
            if (!ScopedHttpAddressResolver.hasConnectCause(primaryEx)) {
                throw primaryEx;
            }
            for (URI alternate : ScopedHttpAddressResolver.resolveAlternateUris(targetUri)) {
                try {
                    return dispatchRequest(config, alternate, method);
                } catch (RuntimeException ignored) {
                    // Continue through resolved alternate addresses.
                }
            }
            throw primaryEx;
        }
    }

    private static Response dispatchRequest(RestAssuredConfig config, URI uri, String method) {
        return switch (method) {
            case "HEAD" -> RestAssured.given().config(config).when().head(uri);
            case "OPTIONS" -> RestAssured.given().config(config).when().options(uri);
            default -> RestAssured.given().config(config).when().get(uri);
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
