package com.sentinelx.qa.api;

import io.restassured.RestAssured;
import io.restassured.config.HttpClientConfig;
import io.restassured.config.RedirectConfig;
import io.restassured.config.RestAssuredConfig;
import io.restassured.http.Header;
import io.restassured.response.Response;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Executes fail-closed REST Assured API checks strictly against scope-authorized targets.
 */
public final class RestAssuredApiRunner {

    private static final int DEFAULT_TIMEOUT_MS = 10_000;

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
        try {
            Response response = switch (normalizedMethod) {
                case "HEAD" -> RestAssured.given().config(config).when().head(targetUrl);
                case "OPTIONS" -> RestAssured.given().config(config).when().options(targetUrl);
                default -> RestAssured.given().config(config).when().get(targetUrl);
            };
            long durationMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
            int statusCode = response.statusCode();
            byte[] bodyBytes = response.asByteArray();
            Map<String, String> headers = new LinkedHashMap<>();
            for (Header header : response.headers()) {
                headers.putIfAbsent(header.getName().toLowerCase(Locale.ROOT), header.getValue());
            }
            boolean passed = statusCode >= 200 && statusCode < 400;
            String failure = passed
                    ? null
                    : "Endpoint returned HTTP " + statusCode + " instead of 2xx/3xx";
            return new ApiProbeResult(
                    targetUrl,
                    normalizedMethod,
                    statusCode,
                    durationMs,
                    bodyBytes == null ? 0 : bodyBytes.length,
                    response.contentType(),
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
                    "REST probe error: " + ex.getMessage(),
                    Map.of());
        }
    }
}
