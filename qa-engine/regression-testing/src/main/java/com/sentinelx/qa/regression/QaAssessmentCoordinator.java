package com.sentinelx.qa.regression;

import com.sentinelx.qa.api.ApiProbeResult;
import com.sentinelx.qa.api.PerformanceMetrics;
import com.sentinelx.qa.api.PerformanceProbeRunner;
import com.sentinelx.qa.api.RestAssuredApiRunner;
import com.sentinelx.qa.ui.AccessibilityAuditResult;
import com.sentinelx.qa.ui.PlaywrightUiRunner;
import com.sentinelx.qa.ui.UiProbeResult;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Coordinates Phase 4 UI, API, Performance, Accessibility, Compatibility, and Regression probes.
 */
public final class QaAssessmentCoordinator {

    private final RegressionSuiteContext context;

    public QaAssessmentCoordinator(RegressionSuiteContext context) {
        this.context = Objects.requireNonNull(context, "context must not be null");
    }

    /**
     * Executes requested Phase 4 QA checks strictly against a scope-validated target.
     */
    public QaSuiteReport execute(QaCategoryRunSpec spec) {
        Objects.requireNonNull(spec, "spec must not be null");
        context.scopeGuard().assertAuthorized(spec.targetUrl());

        Set<String> categories = normalizeCategories(spec.categories());
        List<QaExecutedCheck> checks = new ArrayList<>();
        List<QaDefectFinding> defects = new ArrayList<>();

        long startMs = System.currentTimeMillis();
        long p95Ms = 0L;
        int accessibilityScore = 100;

        UiProbeResult uiProbe = null;
        if (needsUiOrDom(categories)) {
            Path shotPath = spec.screenshotDirectory() != null
                    ? spec.screenshotDirectory().resolve(spec.assessmentKey() + "-ui.png")
                    : null;
            PlaywrightUiRunner uiRunner = new PlaywrightUiRunner(
                    context.uiConfig(),
                    context.scopeGuard()::assertAuthorized);
            uiProbe = uiRunner.inspect(spec.targetUrl(), shotPath);
            accessibilityScore = uiProbe.accessibilityAudit().score();
        }

        if (categories.contains("FUNCTIONAL_QA") || categories.contains("UI_TESTING")) {
            if (uiProbe != null) {
                String status = uiProbe.passed() ? "PASSED" : "FAILED";
                checks.add(new QaExecutedCheck(
                        "QA-UI-01",
                        "Browser DOM render and functional reachability check",
                        "UI",
                        "P0",
                        status,
                        uiProbe.durationMs(),
                        uiProbe.browserEngine(),
                        uiProbe.failureReason(),
                        uiProbe.screenshotPath()));
                if (!uiProbe.passed()) {
                    defects.add(new QaDefectFinding(
                            "UI functional probe failed on " + spec.targetUrl(),
                            "Engine " + uiProbe.browserEngine() + " reported: " + uiProbe.failureReason(),
                            "HIGH",
                            "UI_TESTING",
                            "QA-UI-01"));
                }
            }
        }

        if (categories.contains("ACCESSIBILITY_TESTING") && uiProbe != null) {
            AccessibilityAuditResult a11y = uiProbe.accessibilityAudit();
            boolean a11yPassed = a11y.score() >= 80;
            String reason = a11y.accessibilityFindings().isEmpty()
                    ? null
                    : String.join("; ", a11y.accessibilityFindings());
            checks.add(new QaExecutedCheck(
                    "QA-A11Y-01",
                    "WCAG accessibility landmarks, labels, and alt text check",
                    "UI",
                    "P1",
                    a11yPassed ? "PASSED" : "FAILED",
                    uiProbe.durationMs(),
                    uiProbe.browserEngine(),
                    reason,
                    uiProbe.screenshotPath()));
            if (!a11yPassed) {
                defects.add(new QaDefectFinding(
                        "Accessibility score " + a11y.score() + "/100 below threshold (80)",
                        reason == null ? "Accessibility audit detected WCAG compliance gaps" : reason,
                        a11y.score() < 50 ? "HIGH" : "MEDIUM",
                        "ACCESSIBILITY_TESTING",
                        "QA-A11Y-01"));
            }
        }

        if (categories.contains("COMPATIBILITY_TESTING") && uiProbe != null) {
            List<String> compatIssues = uiProbe.accessibilityAudit().compatibilityFindings();
            boolean compatPassed = uiProbe.passed() && compatIssues.isEmpty();
            String reason = !uiProbe.passed()
                    ? uiProbe.failureReason()
                    : (compatIssues.isEmpty() ? null : String.join("; ", compatIssues));
            checks.add(new QaExecutedCheck(
                    "QA-COMPAT-01",
                    "Cross-browser DOCTYPE and responsive viewport compatibility check",
                    "UI",
                    "P2",
                    compatPassed ? "PASSED" : "FAILED",
                    uiProbe.durationMs(),
                    uiProbe.browserEngine(),
                    reason,
                    uiProbe.screenshotPath()));
            if (!compatPassed) {
                defects.add(new QaDefectFinding(
                        "Browser compatibility metadata check failed",
                        reason == null ? "Missing HTML5 DOCTYPE or viewport meta tag" : reason,
                        "LOW",
                        "COMPATIBILITY_TESTING",
                        "QA-COMPAT-01"));
            }
        }

        if (categories.contains("API_TESTING")) {
            RestAssuredApiRunner apiRunner = new RestAssuredApiRunner(context.scopeGuard());
            ApiProbeResult apiResult = apiRunner.probeEndpoint(spec.targetUrl(), "GET");
            checks.add(new QaExecutedCheck(
                    "QA-API-01",
                    "REST Assured HTTP GET endpoint contract & status check",
                    "API",
                    "P0",
                    apiResult.passed() ? "PASSED" : "FAILED",
                    apiResult.durationMs(),
                    "REST_ASSURED",
                    apiResult.failureReason(),
                    null));
            if (!apiResult.passed()) {
                defects.add(new QaDefectFinding(
                        "API probe failed with HTTP " + apiResult.statusCode(),
                        "REST Assured probe against " + spec.targetUrl() + " failed: " + apiResult.failureReason(),
                        apiResult.statusCode() >= 500 || apiResult.statusCode() == 0 ? "CRITICAL" : "HIGH",
                        "API_TESTING",
                        "QA-API-01"));
            }
        }

        if (categories.contains("PERFORMANCE_TESTING")) {
            PerformanceProbeRunner perfRunner = new PerformanceProbeRunner(context.scopeGuard());
            long budget = spec.p95LatencyBudgetMs() > 0 ? spec.p95LatencyBudgetMs() : 2_000L;
            PerformanceMetrics metrics = perfRunner.measure(spec.targetUrl(), 3, budget);
            p95Ms = metrics.p95Ms();
            checks.add(new QaExecutedCheck(
                    "QA-PERF-01",
                    "HTTP response p95 latency budget check (<= " + metrics.thresholdMs() + "ms)",
                    "REGRESSION",
                    "P1",
                    metrics.passedThreshold() ? "PASSED" : "FAILED",
                    Math.max(1L, Math.round(metrics.avgMs())),
                    "JAVA_HTTP_PERF",
                    metrics.failureReason(),
                    null));
            if (!metrics.passedThreshold()) {
                defects.add(new QaDefectFinding(
                        "Performance budget exceeded (p95=" + metrics.p95Ms() + "ms)",
                        metrics.failureReason() == null ? "Latency threshold exceeded" : metrics.failureReason(),
                        "MEDIUM",
                        "PERFORMANCE_TESTING",
                        "QA-PERF-01"));
            }
        }

        if (categories.contains("REGRESSION_TESTING")) {
            long failedSoFar = checks.stream().filter(c -> !"PASSED".equals(c.status())).count();
            boolean regPassed = failedSoFar == 0;
            String regReason = regPassed ? null : failedSoFar + " prerequisite QA probe(s) failed during regression run";
            checks.add(new QaExecutedCheck(
                    "QA-REG-01",
                    "Regression verification gate across executed UI/API checks",
                    "REGRESSION",
                    "P0",
                    regPassed ? "PASSED" : "FAILED",
                    1L,
                    context.suiteName(),
                    regReason,
                    null));
        }

        int passedCount = (int) checks.stream().filter(c -> "PASSED".equals(c.status())).count();
        int failedCount = checks.size() - passedCount;
        long totalDuration = Math.max(1L, System.currentTimeMillis() - startMs);
        return new QaSuiteReport(
                spec.assessmentKey(),
                spec.targetUrl(),
                passedCount,
                failedCount,
                totalDuration,
                p95Ms,
                accessibilityScore,
                List.copyOf(checks),
                List.copyOf(defects));
    }

    private static boolean needsUiOrDom(Set<String> categories) {
        return categories.contains("FUNCTIONAL_QA")
                || categories.contains("UI_TESTING")
                || categories.contains("ACCESSIBILITY_TESTING")
                || categories.contains("COMPATIBILITY_TESTING");
    }

    private static Set<String> normalizeCategories(List<String> requested) {
        Set<String> normalized = new LinkedHashSet<>();
        if (requested != null) {
            for (String item : requested) {
                if (item != null && !item.isBlank()) {
                    normalized.add(item.trim().toUpperCase(Locale.ROOT));
                }
            }
        }
        return normalized;
    }
}
