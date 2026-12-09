package com.sentinelx.qa.regression;

import com.sentinelx.qa.api.ApiContractMutationReport;
import com.sentinelx.qa.api.ApiNegativeProbeReport;
import com.sentinelx.qa.api.ApiProbeResult;
import com.sentinelx.qa.api.PerformanceMetrics;
import com.sentinelx.qa.api.PerformanceProbeRunner;
import com.sentinelx.qa.api.RestAssuredApiRunner;
import com.sentinelx.qa.ui.AccessibilityAuditResult;
import com.sentinelx.qa.ui.HealedLocatorEvent;
import com.sentinelx.qa.ui.PlaywrightUiRunner;
import com.sentinelx.qa.ui.SeleniumWebDriverRunner;
import com.sentinelx.qa.ui.UiDriverConfig;
import com.sentinelx.qa.ui.UiFailureCategory;
import com.sentinelx.qa.ui.UiJourneyStep;
import com.sentinelx.qa.ui.UiProbeResult;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;
import org.openqa.selenium.WebDriver;

/**
 * Coordinates automated UI, API, Performance, Accessibility, Compatibility, and Regression probes.
 */
public final class QaAssessmentCoordinator {

    private final RegressionSuiteContext context;
    private final Supplier<WebDriver> seleniumDriverSupplier;

    public QaAssessmentCoordinator(RegressionSuiteContext context) {
        this(context, null);
    }

    public QaAssessmentCoordinator(RegressionSuiteContext context, Supplier<WebDriver> seleniumDriverSupplier) {
        this.context = Objects.requireNonNull(context, "context must not be null");
        this.seleniumDriverSupplier = seleniumDriverSupplier;
    }

    /**
     * Executes requested automated QA checks strictly against a scope-validated target.
     */
    public QaSuiteReport execute(QaCategoryRunSpec spec) {
        Objects.requireNonNull(spec, "spec must not be null");
        String targetUrl = spec.targetUrl();
        boolean hasHttpTarget = targetUrl != null
                && (targetUrl.toLowerCase(Locale.ROOT).startsWith("http://")
                || targetUrl.toLowerCase(Locale.ROOT).startsWith("https://"));

        if ("WHITE_BOX".equalsIgnoreCase(spec.mode()) || !hasHttpTarget) {
            List<QaExecutedCheck> whiteBoxChecks = List.of(new QaExecutedCheck(
                    "QA-SCOPE-INFO",
                    "White-box repository checks delegated to security SAST/SCA worker",
                    "SECURITY_QA",
                    "P2",
                    "SKIPPED",
                    0L,
                    "CONTROL_PLANE",
                    "Not evaluated: white-box mode runs repository scanners rather than live HTTP/UI QA",
                    null));
            return new QaSuiteReport(
                    spec.assessmentKey(),
                    targetUrl,
                    0,
                    0,
                    0L,
                    0L,
                    null,
                    whiteBoxChecks,
                    List.of());
        }

        context.scopeGuard().assertAuthorized(targetUrl);

        Set<String> categories = normalizeCategories(spec.categories());
        List<QaExecutedCheck> checks = new ArrayList<>();
        List<QaDefectFinding> defects = new ArrayList<>();
        List<QaCollectedArtifact> artifacts = new ArrayList<>();
        String openApiMutationReportJson = null;

        long startMs = System.currentTimeMillis();
        long p95Ms = 0L;
        Integer accessibilityScore = null;

        UiDriverConfig effectiveUiConfig = context.uiConfig().withTraceAndJourney(
                spec.captureTrace() || context.uiConfig().captureTrace(),
                spec.executeMultiStepJourney() || context.uiConfig().executeMultiStepJourney());
        String normalizedUiEngine = spec.uiEngine() == null ? "PLAYWRIGHT"
                : spec.uiEngine().trim().toUpperCase(Locale.ROOT);
        boolean runPlaywright = !"SELENIUM".equals(normalizedUiEngine);
        boolean runSelenium = "SELENIUM".equals(normalizedUiEngine) || "BOTH".equals(normalizedUiEngine);
        List<UiJourneyStep> steps = spec.customJourneySteps() == null ? List.of() : spec.customJourneySteps();

        UiProbeResult playwrightProbe = null;
        UiProbeResult seleniumProbe = null;
        if (needsUiOrDom(categories)) {
            if (runPlaywright) {
                Path shotPath = spec.captureScreenshot() && spec.screenshotDirectory() != null
                        ? spec.screenshotDirectory().resolve(spec.assessmentKey() + "-ui.png")
                        : null;
                Path tracePath = effectiveUiConfig.captureTrace() && spec.screenshotDirectory() != null
                        ? spec.screenshotDirectory().resolve(spec.assessmentKey() + "-trace.zip")
                        : null;
                PlaywrightUiRunner uiRunner = new PlaywrightUiRunner(
                        effectiveUiConfig,
                        context.scopeGuard()::assertAuthorized);
                playwrightProbe = uiRunner.inspectJourney(targetUrl, shotPath, tracePath, steps);
                collectUiArtifacts(playwrightProbe, artifacts);
            }
            if (runSelenium) {
                SeleniumWebDriverRunner seleniumRunner = new SeleniumWebDriverRunner(
                        effectiveUiConfig,
                        spec.screenshotDirectory(),
                        context.scopeGuard()::assertAuthorized,
                        seleniumDriverSupplier);
                seleniumProbe = seleniumRunner.probeJourney(targetUrl, steps);
                if (seleniumProbe.screenshotPath() != null) {
                    Path p = Path.of(seleniumProbe.screenshotPath());
                    artifacts.add(new QaCollectedArtifact(
                            "SELENIUM_SCREENSHOT_PNG",
                            p.getFileName().toString(),
                            "image/png",
                            p.toString(),
                            null));
                }
            }
        }
        UiProbeResult uiProbe = "SELENIUM".equals(normalizedUiEngine)
                ? seleniumProbe
                : (playwrightProbe != null ? playwrightProbe : seleniumProbe);
        if (uiProbe != null && uiProbe.accessibilityAudit() != null) {
            accessibilityScore = uiProbe.accessibilityAudit().score();
        }

        if (categories.contains("FUNCTIONAL_QA") || categories.contains("UI_TESTING")) {
            if (uiProbe != null) {
                String status = uiProbe.passed() ? "PASSED" : "FAILED";
                List<HealedLocatorEvent> healed = uiProbe.healedLocators() == null
                        ? List.of()
                        : uiProbe.healedLocators();
                String healingSummary = summarizeHealing(healed);
                String failureCategory = uiProbe.failureCategory() != null
                        ? uiProbe.failureCategory()
                        : UiFailureCategory.classify(
                                uiProbe.passed(),
                                uiProbe.httpStatus(),
                                uiProbe.consoleErrors(),
                                uiProbe.failureReason(),
                                healed);
                String primaryCaseKey = "SELENIUM".equals(normalizedUiEngine) ? "QA-SELENIUM-01" : "QA-UI-01";
                String primaryTitle = "SELENIUM".equals(normalizedUiEngine)
                        ? "Selenium WebDriver browser automation & form journey check"
                        : "Browser DOM render and functional reachability check";
                checks.add(new QaExecutedCheck(
                        primaryCaseKey,
                        primaryTitle,
                        "UI",
                        "P0",
                        status,
                        uiProbe.durationMs(),
                        uiProbe.browserEngine(),
                        uiProbe.failureReason(),
                        uiProbe.screenshotPath(),
                        uiProbe.tracePath(),
                        failureCategory,
                        healed.size(),
                        healingSummary,
                        uiProbe.domStructureDigest()));
                if (!uiProbe.passed()) {
                    defects.add(new QaDefectFinding(
                            "UI functional probe failed on " + targetUrl + " [" + failureCategory + "]",
                            "Engine " + uiProbe.browserEngine() + " reported: " + uiProbe.failureReason(),
                            "HIGH",
                            "UI_TESTING",
                            primaryCaseKey));
                }
                if (effectiveUiConfig.executeMultiStepJourney()) {
                    boolean isHttpOnly = "HTTP_HTML_ONLY".equals(uiProbe.browserEngine());
                    String journeyStatus;
                    String journeyReason;
                    if (isHttpOnly) {
                        journeyStatus = !steps.isEmpty() ? "FAILED" : "SKIPPED";
                        journeyReason = "Interactive browser capture disabled; multi-step UI journey did not execute";
                    } else {
                        journeyStatus = status;
                        journeyReason = uiProbe.failureReason();
                    }
                    checks.add(new QaExecutedCheck(
                            "QA-UI-JOURNEY-01",
                            "Multi-step browser DOM form & navigation journey",
                            "UI",
                            "P1",
                            journeyStatus,
                            uiProbe.durationMs(),
                            uiProbe.browserEngine(),
                            journeyReason,
                            uiProbe.screenshotPath(),
                            uiProbe.tracePath(),
                            "FAILED".equals(journeyStatus) ? failureCategory : UiFailureCategory.NONE,
                            healed.size(),
                            healingSummary,
                            uiProbe.domStructureDigest()));
                }
                if (!healed.isEmpty()) {
                    checks.add(new QaExecutedCheck(
                            "QA-UI-HEAL-01",
                            "Self-healing UI locator fallback audit",
                            "UI",
                            "P2",
                            "PASSED",
                            0L,
                            uiProbe.browserEngine(),
                            healingSummary,
                            uiProbe.screenshotPath(),
                            uiProbe.tracePath(),
                            UiFailureCategory.LOCATOR_DRIFT,
                            healed.size(),
                            healingSummary,
                            uiProbe.domStructureDigest()));
                }
                if ("BOTH".equals(normalizedUiEngine) && seleniumProbe != null) {
                    String selStatus = seleniumProbe.passed() ? "PASSED" : "FAILED";
                    checks.add(new QaExecutedCheck(
                            "QA-SELENIUM-01",
                            "Selenium WebDriver browser automation & form journey check",
                            "UI",
                            "P1",
                            selStatus,
                            seleniumProbe.durationMs(),
                            seleniumProbe.browserEngine(),
                            seleniumProbe.failureReason(),
                            seleniumProbe.screenshotPath(),
                            null,
                            seleniumProbe.failureCategory(),
                            seleniumProbe.healedLocators() == null ? 0 : seleniumProbe.healedLocators().size(),
                            summarizeHealing(seleniumProbe.healedLocators()),
                            seleniumProbe.domStructureDigest()));
                    if ("FAILED".equals(selStatus)) {
                        defects.add(new QaDefectFinding(
                                "Selenium WebDriver check failed on " + targetUrl,
                                seleniumProbe.failureReason(),
                                "HIGH",
                                "UI_TESTING",
                                "QA-SELENIUM-01"));
                    }
                }
            }
        }

        if (categories.contains("ACCESSIBILITY_TESTING") && uiProbe != null) {
            AccessibilityAuditResult a11y = uiProbe.accessibilityAudit();
            if (a11y == null) {
                checks.add(new QaExecutedCheck(
                        "QA-A11Y-01",
                        "WCAG accessibility landmarks, labels, and alt text check",
                        "UI",
                        "P1",
                        "FAILED",
                        uiProbe.durationMs(),
                        uiProbe.browserEngine(),
                        uiProbe.failureReason() != null
                                ? uiProbe.failureReason()
                                : "Accessibility not evaluated: DOM did not load",
                        uiProbe.screenshotPath()));
            } else {
                boolean a11yPassed = uiProbe.httpStatus() != 0 || uiProbe.passed()
                        ? a11y.score() >= 80
                        : false;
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
        }

        if (categories.contains("COMPATIBILITY_TESTING") && uiProbe != null) {
            AccessibilityAuditResult a11y = uiProbe.accessibilityAudit();
            if (a11y == null) {
                checks.add(new QaExecutedCheck(
                        "QA-COMPAT-01",
                        "Cross-browser DOCTYPE, viewport, and responsive overflow check",
                        "UI",
                        "P2",
                        "FAILED",
                        uiProbe.durationMs(),
                        uiProbe.browserEngine(),
                        uiProbe.failureReason() != null
                                ? uiProbe.failureReason()
                                : "Browser compatibility not evaluated: DOM did not load",
                        uiProbe.screenshotPath()));
            } else {
                List<String> compatIssues = a11y.compatibilityFindings();
                boolean compatPassed = uiProbe.passed() && compatIssues.isEmpty();
                String reason = !uiProbe.passed()
                        ? uiProbe.failureReason()
                        : (compatIssues.isEmpty() ? null : String.join("; ", compatIssues));
                checks.add(new QaExecutedCheck(
                        "QA-COMPAT-01",
                        "Cross-browser DOCTYPE, viewport, and responsive overflow check",
                        "UI",
                        "P2",
                        compatPassed ? "PASSED" : "FAILED",
                        uiProbe.durationMs(),
                        uiProbe.browserEngine(),
                        reason,
                        uiProbe.screenshotPath()));
                if (!compatPassed && uiProbe.passed()) {
                    defects.add(new QaDefectFinding(
                            "Browser compatibility metadata check failed",
                            reason == null ? "Missing HTML5 DOCTYPE or viewport meta tag" : reason,
                            "LOW",
                            "COMPATIBILITY_TESTING",
                            "QA-COMPAT-01"));
                }
            }
        }

        boolean needsConfigHeaders = categories.contains("CONFIGURATION_TESTING")
                || categories.contains("SECURITY_TESTING");
        ApiProbeResult apiResult = null;
        RestAssuredApiRunner apiRunner = null;
        if (categories.contains("API_TESTING") || needsConfigHeaders) {
            apiRunner = new RestAssuredApiRunner(context.scopeGuard());
            apiResult = apiRunner.probeEndpoint(targetUrl, "GET");
        }

        if (categories.contains("API_TESTING") && apiResult != null) {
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
                        "REST Assured probe against " + targetUrl + " failed: " + apiResult.failureReason(),
                        apiResult.statusCode() >= 500 || apiResult.statusCode() == 0 ? "CRITICAL" : "HIGH",
                        "API_TESTING",
                        "QA-API-01"));
            }
            if (effectiveUiConfig.executeMultiStepJourney()
                    || (spec.openApiSpecUrl() != null && !spec.openApiSpecUrl().isBlank())
                    || spec.runApiMutations()) {
                boolean mutate = spec.runApiMutations() || effectiveUiConfig.executeMultiStepJourney();
                ApiContractMutationReport contractReport = apiRunner.validateOpenApiContractAndMutations(
                        targetUrl, spec.openApiSpecUrl(), mutate);
                openApiMutationReportJson = contractReport.toJson();
                artifacts.add(new QaCollectedArtifact(
                        "OPENAPI_MUTATION_JSON",
                        spec.assessmentKey() + "-openapi-contract.json",
                        "application/json",
                        null,
                        openApiMutationReportJson));
                if (contractReport.endpointsDiscovered() > 0 || !contractReport.violations().isEmpty()) {
                    boolean schemaOk = contractReport.schemaViolationCount() == 0;
                    String schemaReason = schemaOk
                            ? "Validated " + contractReport.endpointsValidated() + "/"
                                    + contractReport.endpointsDiscovered() + " OpenAPI endpoint schemas"
                            : String.join("; ", contractReport.violations());
                    checks.add(new QaExecutedCheck(
                            "QA-API-CONTRACT-01",
                            "OpenAPI schema discovery & recursive JSON Schema validation",
                            "API",
                            "P1",
                            schemaOk ? "PASSED" : "FAILED",
                            contractReport.durationMs(),
                            "REST_ASSURED_OPENAPI",
                            schemaOk ? null : schemaReason,
                            null,
                            null,
                            schemaOk ? UiFailureCategory.NONE : UiFailureCategory.APP_DEFECT,
                            0,
                            null,
                            null));
                    if (!schemaOk) {
                        defects.add(new QaDefectFinding(
                                "OpenAPI contract violation on " + contractReport.specUrl(),
                                schemaReason,
                                "HIGH",
                                "API_TESTING",
                                "QA-API-CONTRACT-01"));
                    }
                    if (contractReport.mutationsExecuted() > 0) {
                        boolean mutOk = contractReport.unhandled5xxCount() == 0
                                && contractReport.mutationsSurvived() == 0;
                        checks.add(new QaExecutedCheck(
                                "QA-API-MUTATION-01",
                                "Safe OpenAPI schema mutation & boundary-value resilience testing",
                                "API",
                                "P1",
                                mutOk ? "PASSED" : "FAILED",
                                contractReport.durationMs(),
                                "API_MUTATION_ENGINE",
                                contractReport.summary(),
                                null,
                                null,
                                mutOk ? UiFailureCategory.NONE : UiFailureCategory.APP_DEFECT,
                                0,
                                null,
                                null));
                        if (!mutOk) {
                            defects.add(new QaDefectFinding(
                                    "API mutation/boundary resilience failure",
                                    contractReport.summary(),
                                    contractReport.unhandled5xxCount() > 0 ? "HIGH" : "MEDIUM",
                                    "API_TESTING",
                                    "QA-API-MUTATION-01"));
                        }
                    }
                } else {
                    boolean explicitOrUnreachable = (spec.openApiSpecUrl() != null && !spec.openApiSpecUrl().isBlank())
                            || apiResult.statusCode() <= 0;
                    String contractStatus = explicitOrUnreachable ? "FAILED" : "SKIPPED";
                    checks.add(new QaExecutedCheck(
                            "QA-API-CONTRACT-01",
                            "OpenAPI schema discovery & recursive JSON Schema validation",
                            "API",
                            "P1",
                            contractStatus,
                            contractReport.durationMs(),
                            "REST_ASSURED_OPENAPI",
                            contractReport.summary(),
                            null,
                            null,
                            explicitOrUnreachable ? UiFailureCategory.INFRA_FLAKE : UiFailureCategory.NONE,
                            0,
                            null,
                            null));
                }
                ApiNegativeProbeReport negativeReport = apiRunner.runNegativeAndBoundaryProbes(targetUrl, List.of());
                boolean boundaryOk = negativeReport.probesExecuted() > 0 && negativeReport.passed();
                checks.add(new QaExecutedCheck(
                        "QA-API-BOUNDARY-01",
                        "API boundary query & malformed payload resilience probe",
                        "API",
                        "P1",
                        boundaryOk ? "PASSED" : "FAILED",
                        negativeReport.durationMs(),
                        "REST_ASSURED_FUZZER",
                        boundaryOk ? null : negativeReport.summary(),
                        null,
                        null,
                        boundaryOk ? UiFailureCategory.NONE : UiFailureCategory.APP_DEFECT,
                        0,
                        null,
                        null));
                if (!boundaryOk && negativeReport.probesExecuted() > 0) {
                    defects.add(new QaDefectFinding(
                            "API boundary / error handling defect on " + negativeReport.targetUrl(),
                            negativeReport.summary(),
                            negativeReport.exceptionDisclosureCount() > 0 ? "HIGH" : "MEDIUM",
                            "API_TESTING",
                            "QA-API-BOUNDARY-01"));
                }
            }
        }

        if (needsConfigHeaders && apiResult != null) {
            List<String> missingHeaders = new ArrayList<>();
            if (!apiResult.responseHeaders().containsKey("x-content-type-options")) {
                missingHeaders.add("X-Content-Type-Options");
            }
            if (!apiResult.responseHeaders().containsKey("x-frame-options")
                    && !apiResult.responseHeaders().containsKey("content-security-policy")) {
                missingHeaders.add("X-Frame-Options/CSP");
            }
            boolean hdrOk = apiResult.statusCode() > 0 && missingHeaders.isEmpty();
            String hdrReason = apiResult.statusCode() <= 0
                    ? apiResult.failureReason()
                    : (missingHeaders.isEmpty()
                            ? null
                            : "Missing hardening header(s): " + String.join(", ", missingHeaders));
            checks.add(new QaExecutedCheck(
                    "QA-CFG-01",
                    "Baseline HTTP hardening header inspection (passive configuration check)",
                    "SECURITY_QA",
                    "P2",
                    hdrOk ? "PASSED" : "FAILED",
                    apiResult.durationMs(),
                    "HEADER_INSPECTOR",
                    hdrReason,
                    null));
            if (!hdrOk && apiResult.statusCode() > 0) {
                defects.add(new QaDefectFinding(
                        "Missing baseline HTTP security headers",
                        hdrReason,
                        "LOW",
                        "CONFIGURATION_TESTING",
                        "QA-CFG-01"));
            }
        }

        if (categories.contains("DEPENDENCY_TESTING")) {
            checks.add(new QaExecutedCheck(
                    "QA-SCA-INFO",
                    "Dependency SCA scan delegated to Trivy/Semgrep worker",
                    "SECURITY_QA",
                    "P2",
                    "SKIPPED",
                    0L,
                    "CONTROL_PLANE",
                    "Not evaluated in live QA runner: run white-box Security Scan for dependency SCA",
                    null));
        }

        if (categories.contains("PERFORMANCE_TESTING")) {
            PerformanceProbeRunner perfRunner = new PerformanceProbeRunner(context.scopeGuard());
            long budget = spec.p95LatencyBudgetMs() > 0 ? spec.p95LatencyBudgetMs() : 2_000L;
            PerformanceMetrics metrics = perfRunner.measure(targetUrl, 3, budget);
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
            Map<String, String> baseline = spec.parentCheckStatuses() == null
                    ? Map.of()
                    : spec.parentCheckStatuses();
            int fixedCount = 0;
            int regressedCount = 0;
            int stillFailingCount = 0;
            for (QaExecutedCheck current : checks) {
                String prior = baseline.get(current.caseKey());
                if (prior == null) {
                    continue;
                }
                boolean curFail = "FAILED".equals(current.status()) || "ERROR".equals(current.status());
                boolean prevFail = "FAILED".equals(prior) || "ERROR".equals(prior);
                if (prevFail && !curFail) {
                    fixedCount++;
                } else if (!prevFail && curFail) {
                    regressedCount++;
                } else if (prevFail && curFail) {
                    stillFailingCount++;
                }
            }
            long failedSoFar = checks.stream()
                    .filter(c -> "FAILED".equals(c.status()) || "ERROR".equals(c.status()))
                    .count();
            boolean regPassed = failedSoFar == 0;
            String regReason;
            if (regPassed) {
                regReason = spec.parentAssessmentKey() != null
                        ? "Retest verified clean vs " + spec.parentAssessmentKey()
                                + (fixedCount > 0 ? " (" + fixedCount + " check(s) fixed)" : "")
                        : null;
            } else {
                regReason = failedSoFar + " prerequisite QA probe(s) failed during regression run"
                        + (!baseline.isEmpty()
                                ? " [newRegressions=" + regressedCount
                                        + ", stillFailing=" + stillFailingCount
                                        + ", fixed=" + fixedCount + "]"
                                : "");
            }
            checks.add(new QaExecutedCheck(
                    "QA-REG-01",
                    "Regression verification gate across executed UI/API checks",
                    "REGRESSION",
                    "P0",
                    regPassed ? "PASSED" : "FAILED",
                    Math.max(0L, System.currentTimeMillis() - startMs),
                    context.suiteName(),
                    regReason,
                    null));
        }

        int passedCount = (int) checks.stream().filter(c -> "PASSED".equals(c.status())).count();
        int failedCount = (int) checks.stream()
                .filter(c -> "FAILED".equals(c.status()) || "ERROR".equals(c.status()))
                .count();
        long totalDuration = Math.max(1L, System.currentTimeMillis() - startMs);
        return new QaSuiteReport(
                spec.assessmentKey(),
                targetUrl,
                passedCount,
                failedCount,
                totalDuration,
                p95Ms,
                accessibilityScore,
                List.copyOf(checks),
                List.copyOf(defects),
                List.copyOf(artifacts),
                openApiMutationReportJson);
    }

    private static void collectUiArtifacts(UiProbeResult uiProbe, List<QaCollectedArtifact> artifacts) {
        if (uiProbe.screenshotPath() != null) {
            Path p = Path.of(uiProbe.screenshotPath());
            artifacts.add(new QaCollectedArtifact(
                    "SCREENSHOT_PNG",
                    p.getFileName().toString(),
                    "image/png",
                    p.toString(),
                    null));
        }
        if (uiProbe.tracePath() != null) {
            Path p = Path.of(uiProbe.tracePath());
            artifacts.add(new QaCollectedArtifact(
                    "PLAYWRIGHT_TRACE_ZIP",
                    p.getFileName().toString(),
                    "application/zip",
                    p.toString(),
                    null));
        }
        if (uiProbe.harPath() != null) {
            Path p = Path.of(uiProbe.harPath());
            artifacts.add(new QaCollectedArtifact(
                    "NETWORK_HAR",
                    p.getFileName().toString(),
                    "application/json",
                    p.toString(),
                    null));
        }
        if (uiProbe.logPath() != null) {
            Path p = Path.of(uiProbe.logPath());
            artifacts.add(new QaCollectedArtifact(
                    "CONSOLE_LOG_JSON",
                    p.getFileName().toString(),
                    "application/json",
                    p.toString(),
                    null));
        }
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

    private static String summarizeHealing(List<HealedLocatorEvent> healed) {
        if (healed == null || healed.isEmpty()) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        int limit = Math.min(healed.size(), 3);
        for (int i = 0; i < limit; i++) {
            HealedLocatorEvent ev = healed.get(i);
            if (i > 0) {
                sb.append("; ");
            }
            sb.append(ev.originalSelector())
                    .append(" -> ")
                    .append(ev.healedSelector())
                    .append(" (")
                    .append(ev.strategy())
                    .append(")");
        }
        return sb.toString();
    }
}
