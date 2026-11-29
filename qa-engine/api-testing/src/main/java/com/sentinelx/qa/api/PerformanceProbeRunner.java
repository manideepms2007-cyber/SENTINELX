package com.sentinelx.qa.api;

import java.io.IOException;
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

        HttpRequest request = HttpRequest.newBuilder(URI.create(targetUrl))
                .GET()
                .timeout(Duration.ofSeconds(10))
                .header("User-Agent", "SentinelX-QA-Performance/1.0")
                .build();

        for (int i = 0; i < effectiveSamples; i++) {
            long startNanos = System.nanoTime();
            try {
                HttpResponse<byte[]> response = httpClient.send(request, HttpResponse.BodyHandlers.ofByteArray());
                long elapsedMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
                timings.add(elapsedMs);
                if (response.statusCode() >= 500) {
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
}
