package com.sentinelx.qa.api;

import java.io.IOException;
import java.net.ConnectException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Measures latency distribution (min, avg, p95, max) against an authorized target URL.
 */
public final class PerformanceProbeRunner {

    private final TargetScopeGuard scopeGuard;
    private final HttpClient httpClient;

    public PerformanceProbeRunner(TargetScopeGuard scopeGuard) {
        this.scopeGuard = Objects.requireNonNull(scopeGuard, "scopeGuard must not be null");
        this.httpClient = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    /**
     * Runs sequential latency samples against an authorized target without following external redirects.
     */
    public PerformanceMetrics measure(String targetUrl, int samples, long p95BudgetMs) {
        scopeGuard.assertAuthorized(targetUrl);
        int effectiveSamples = Math.max(1, Math.min(samples, 20));
        long effectiveBudget = Math.max(10L, p95BudgetMs);
        List<Long> timings = new ArrayList<>(effectiveSamples);
        int failures = 0;

        URI primaryUri = URI.create(targetUrl);
        URI effectiveUri = primaryUri;

        for (int i = 0; i < effectiveSamples; i++) {
            long startNanos = System.nanoTime();
            try {
                HttpResponse<byte[]> response = sendSample(effectiveUri);
                long elapsedMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
                timings.add(elapsedMs);
                if (response.statusCode() >= 500) {
                    failures++;
                }
            } catch (ConnectException connectEx) {
                URI resolved = null;
                HttpResponse<byte[]> altResponse = null;
                for (URI candidate : ScopedHttpAddressResolver.resolveAlternateUris(primaryUri)) {
                    try {
                        altResponse = sendSample(candidate);
                        resolved = candidate;
                        break;
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        break;
                    } catch (IOException ignored) {
                        // Try next alternate resolved address.
                    }
                }
                long elapsedMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
                timings.add(elapsedMs);
                if (altResponse != null) {
                    effectiveUri = resolved;
                    if (altResponse.statusCode() >= 500) {
                        failures++;
                    }
                } else {
                    failures++;
                }
            } catch (IOException | InterruptedException ex) {
                if (ex instanceof InterruptedException) {
                    Thread.currentThread().interrupt();
                }
                long elapsedMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
                timings.add(elapsedMs);
                failures++;
            }
        }

        Collections.sort(timings);
        long minMs = timings.getFirst();
        long maxMs = timings.getLast();
        double avgMs = timings.stream().mapToLong(Long::longValue).average().orElse(0.0);
        int p95Index = (int) Math.ceil(timings.size() * 0.95) - 1;
        long p95Ms = timings.get(Math.max(0, Math.min(timings.size() - 1, p95Index)));
        boolean passed = failures == 0 && p95Ms <= effectiveBudget;
        String failureReason = null;
        if (failures > 0) {
            failureReason = failures + " of " + effectiveSamples + " requests failed or returned HTTP 5xx";
        } else if (p95Ms > effectiveBudget) {
            failureReason = "p95 latency " + p95Ms + "ms exceeded budget of " + effectiveBudget + "ms";
        }

        return new PerformanceMetrics(
                targetUrl,
                effectiveSamples,
                minMs,
                Math.round(avgMs * 10.0) / 10.0,
                p95Ms,
                maxMs,
                passed,
                effectiveBudget,
                failureReason);
    }

    /**
     * Profiles latency budgets sequentially across up to 8 scope-authorized API endpoints.
     */
    public List<PerformanceMetrics> profileEndpoints(
            List<String> targetUrls,
            int samplesPerEndpoint,
            long p95BudgetMs) {
        if (targetUrls == null || targetUrls.isEmpty()) {
            return List.of();
        }
        List<PerformanceMetrics> metrics = new ArrayList<>();
        int limit = Math.min(targetUrls.size(), 8);
        for (int i = 0; i < limit; i++) {
            String candidate = targetUrls.get(i);
            if (candidate != null && !candidate.isBlank()) {
                metrics.add(measure(candidate.trim(), samplesPerEndpoint, p95BudgetMs));
            }
        }
        return List.copyOf(metrics);
    }

    private HttpResponse<byte[]> sendSample(URI uri) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(uri)
                .GET()
                .timeout(Duration.ofSeconds(10))
                .header("User-Agent", "SentinelX-QA-Performance/1.0")
                .build();
        return httpClient.send(request, HttpResponse.BodyHandlers.ofByteArray());
    }
}
