package com.sentinelx.qa.ui;

import com.microsoft.playwright.Browser;
import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.BrowserType;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.Playwright;
import com.microsoft.playwright.Response;
import com.microsoft.playwright.Tracing;
import com.microsoft.playwright.options.LoadState;
import java.io.IOException;
import java.net.ConnectException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Executes scoped Playwright browser UI inspections with authentic PNG screenshots, HAR, traces,
 * and explicit HTTP-only HTML probe mode when browser capture is disabled.
 */
public final class PlaywrightUiRunner {

    private static final Pattern INTERACTIVE_PATTERN =
            Pattern.compile("<(a|button|input|select|textarea)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern TITLE_PATTERN =
            Pattern.compile("<title\\b[^>]*>(.*?)</title>", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);

    private final UiDriverConfig config;
    private final Consumer<String> scopeValidator;
    private final HttpClient httpClient;

    public PlaywrightUiRunner(UiDriverConfig config, Consumer<String> scopeValidator) {
        this.config = Objects.requireNonNull(config, "config must not be null");
        this.scopeValidator = Objects.requireNonNull(scopeValidator, "scopeValidator must not be null");
        this.httpClient = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    /**
     * Runs UI verification against an authorized target URL and saves screenshot evidence if requested.
     */
    public UiProbeResult inspect(String targetUrl, Path screenshotOutputFile) {
        Path traceFile = config.captureTrace() && screenshotOutputFile != null
                ? defaultTracePath(screenshotOutputFile)
                : null;
        return inspectJourney(targetUrl, screenshotOutputFile, traceFile, List.of());
    }

    /**
     * Executes multi-step browser journey instructions with optional Playwright .zip trace capture.
     */
    public UiProbeResult inspectJourney(
            String targetUrl,
            Path screenshotOutputFile,
            Path traceOutputFile,
            List<UiJourneyStep> journeySteps) {
        scopeValidator.accept(targetUrl);
        long startNanos = System.nanoTime();
        if (!config.enableBrowserCapture()) {
            return runHttpHtmlProbe(
                    targetUrl,
                    screenshotOutputFile,
                    journeySteps,
                    startNanos,
                    "Browser capture disabled (enableBrowserCapture=false); executed HTTP HTML inspection only");
        }
        try {
            return runWithPlaywright(
                    targetUrl, screenshotOutputFile, traceOutputFile, journeySteps, startNanos);
        } catch (Exception ex) {
            long durationMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
            String detail = summarizeThrowable(ex);
            String failureMsg = "Playwright browser execution failed: " + detail;
            String savedLogPath = writeExecutionLog(
                    screenshotOutputFile != null ? defaultArtifactPath(screenshotOutputFile, "-browser-log.json") : null,
                    targetUrl,
                    "PLAYWRIGHT_UNAVAILABLE",
                    0,
                    List.of(),
                    List.of(failureMsg),
                    List.of(),
                    List.of("FAIL PLAYWRIGHT_LAUNCH -> " + detail));
            return new UiProbeResult(
                    targetUrl,
                    "PLAYWRIGHT_UNAVAILABLE",
                    "",
                    0,
                    durationMs,
                    false,
                    0,
                    0,
                    null,
                    null,
                    List.of(),
                    failureMsg,
                    null,
                    UiFailureCategory.INFRA_FLAKE,
                    List.of(),
                    null,
                    null,
                    List.of(failureMsg),
                    null,
                    List.of("FAIL PLAYWRIGHT_LAUNCH -> " + detail),
                    savedLogPath);
        }
    }

    private UiProbeResult runWithPlaywright(
            String targetUrl,
            Path screenshotOutputFile,
            Path traceOutputFile,
            List<UiJourneyStep> journeySteps,
            long startNanos) {
        String normalizedBrowser = config.browser() == null
                ? "chrome"
                : config.browser().trim().toLowerCase(Locale.ROOT);
        Playwright.CreateOptions createOptions = new Playwright.CreateOptions()
                .setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD", "1"));
        try (Playwright playwright = Playwright.create(createOptions)) {
            BrowserType.LaunchOptions launchOptions = new BrowserType.LaunchOptions()
                    .setHeadless(config.headless());
            BrowserType browserType;
            String engineLabel;
            if ("firefox".equals(normalizedBrowser)) {
                browserType = playwright.firefox();
                engineLabel = "PLAYWRIGHT_FIREFOX";
            } else if ("webkit".equals(normalizedBrowser)) {
                browserType = playwright.webkit();
                engineLabel = "PLAYWRIGHT_WEBKIT";
            } else {
                String channel = "edge".equals(normalizedBrowser) ? "msedge" : "chrome";
                launchOptions.setChannel(channel);
                browserType = playwright.chromium();
                engineLabel = "PLAYWRIGHT_" + channel.toUpperCase(Locale.ROOT);
            }
            Path harOutputFile = config.captureTrace() && screenshotOutputFile != null
                    ? defaultArtifactPath(screenshotOutputFile, "-network.har")
                    : null;
            Path logOutputFile = screenshotOutputFile != null
                    ? defaultArtifactPath(screenshotOutputFile, "-browser-log.json")
                    : null;
            Browser.NewContextOptions contextOptions = new Browser.NewContextOptions().setViewportSize(1440, 900);
            if (harOutputFile != null) {
                ensureParentDirectory(harOutputFile);
                contextOptions.setRecordHarPath(harOutputFile);
            }
            try (Browser browser = browserType.launch(launchOptions);
                    BrowserContext context = browser.newContext(contextOptions)) {
                boolean recordTrace = traceOutputFile != null;
                if (recordTrace) {
                    ensureParentDirectory(traceOutputFile);
                    context.tracing().start(new Tracing.StartOptions()
                            .setScreenshots(true)
                            .setSnapshots(true)
                            .setSources(true));
                }
                Page page = context.newPage();
                page.setDefaultTimeout(Math.max(1_000, config.defaultTimeout().toMillis()));
                List<String> consoleErrors = new ArrayList<>();
                List<String> networkFailures = new ArrayList<>();
                page.onConsoleMessage(msg -> {
                    if ("error".equalsIgnoreCase(msg.type())) {
                        consoleErrors.add(msg.text());
                    }
                });
                page.onPageError(consoleErrors::add);
                page.onRequestFailed(req -> networkFailures.add(
                        "FAILED " + req.method() + " " + req.url() + " (" + req.failure() + ")"));
                page.onResponse(resp -> {
                    if (resp.status() >= 500) {
                        networkFailures.add("HTTP " + resp.status() + " " + resp.url());
                    }
                });
                List<String> blockedOutOfScope = new ArrayList<>();
                page.route("**/*", route -> {
                    String reqUrl = route.request().url();
                    if (reqUrl.startsWith("http://") || reqUrl.startsWith("https://")) {
                        try {
                            scopeValidator.accept(reqUrl);
                            route.resume();
                        } catch (RuntimeException ex) {
                            blockedOutOfScope.add(route.request().resourceType() + ":" + reqUrl);
                            route.abort("blockedbyclient");
                        }
                    } else {
                        route.resume();
                    }
                });

                Response navResponse = page.navigate(targetUrl);
                int status = navResponse == null ? 0 : navResponse.status();
                try {
                    page.waitForLoadState(LoadState.DOMCONTENTLOADED);
                    page.waitForFunction(
                            "() => Boolean(document.body && (document.body.innerText.trim().length > 0"
                                    + " || document.querySelectorAll('a,button,input,h1').length > 0))",
                            null,
                            new Page.WaitForFunctionOptions().setTimeout(2_000));
                } catch (RuntimeException ignored) {
                    // Static or empty harness pages may not hydrate body text dynamically.
                }

                List<HealedLocatorEvent> healedLocators = new ArrayList<>();
                List<String> stepOutcomes = new ArrayList<>();
                stepOutcomes.add("NAVIGATE " + targetUrl + " -> HTTP " + status);
                String journeyFailure = executePlaywrightJourney(
                        page,
                        targetUrl,
                        journeySteps,
                        config.executeMultiStepJourney(),
                        scopeValidator,
                        healedLocators,
                        stepOutcomes);

                List<String> viewportIssues = checkResponsiveViewports(page);
                String title = page.title();
                String html = page.content();
                int interactiveCount = evaluateDomInteractiveCount(page, html);
                AccessibilityAuditResult a11y = AccessibilityAnalyzer.analyzeIfLoaded(html, title, viewportIssues);
                String domDigest = SelfHealingLocatorSupport.computeDomDigest(html);
                String ariaSummary = SelfHealingLocatorSupport.buildAriaSummary(html, title);

                String savedPath = null;
                if (screenshotOutputFile != null) {
                    ensureParentDirectory(screenshotOutputFile);
                    page.screenshot(new Page.ScreenshotOptions().setPath(screenshotOutputFile).setFullPage(true));
                    savedPath = screenshotOutputFile.toString();
                }
                String savedTracePath = null;
                if (recordTrace) {
                    context.tracing().stop(new Tracing.StopOptions().setPath(traceOutputFile));
                    savedTracePath = traceOutputFile.toString();
                }
                context.close();
                String savedHarPath = harOutputFile != null && Files.exists(harOutputFile)
                        ? harOutputFile.toString()
                        : null;
                String savedLogPath = writeExecutionLog(
                        logOutputFile,
                        targetUrl,
                        engineLabel,
                        status,
                        consoleErrors,
                        networkFailures,
                        blockedOutOfScope,
                        stepOutcomes);

                long durationMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
                boolean passed = status >= 200
                        && status < 400
                        && consoleErrors.isEmpty()
                        && networkFailures.isEmpty()
                        && journeyFailure == null;
                String failureReason = journeyFailure != null
                        ? journeyFailure
                        : buildFailureReason(status, consoleErrors, networkFailures);
                String failureCategory = UiFailureCategory.classify(
                        passed, status, consoleErrors, failureReason, healedLocators);
                return new UiProbeResult(
                        targetUrl,
                        engineLabel,
                        title,
                        status,
                        durationMs,
                        passed,
                        interactiveCount,
                        consoleErrors.size(),
                        savedPath,
                        a11y,
                        List.copyOf(consoleErrors),
                        failureReason,
                        savedTracePath,
                        failureCategory,
                        List.copyOf(healedLocators),
                        domDigest,
                        ariaSummary,
                        List.copyOf(networkFailures),
                        savedHarPath,
                        List.copyOf(stepOutcomes),
                        savedLogPath);
            }
        }
    }

    private static Path defaultArtifactPath(Path screenshotFile, String suffix) {
        String name = screenshotFile.getFileName().toString();
        String stem = name.endsWith(".png") ? name.substring(0, name.length() - 4) : name;
        return screenshotFile.resolveSibling(stem + suffix);
    }

    private static Path defaultTracePath(Path screenshotFile) {
        return defaultArtifactPath(screenshotFile, "-trace.zip");
    }

    private static String executePlaywrightJourney(
            Page page,
            String baseUrl,
            List<UiJourneyStep> steps,
            boolean autoMultiStep,
            Consumer<String> scopeValidator,
            List<HealedLocatorEvent> healedLocators,
            List<String> stepOutcomes) {
        if (steps != null && !steps.isEmpty()) {
            for (UiJourneyStep step : steps) {
                if (step == null || step.action() == null) {
                    continue;
                }
                String action = step.action().trim().toUpperCase(Locale.ROOT);
                switch (action) {
                    case "NAVIGATE" -> {
                        if (step.value() == null || step.value().isBlank()) {
                            stepOutcomes.add("FAIL NAVIGATE (empty target)");
                            return "Missing target URL in NAVIGATE step";
                        }
                        String resolvedNavUrl = URI.create(baseUrl)
                                .resolve(step.value().trim())
                                .toString();
                        scopeValidator.accept(resolvedNavUrl);
                        Response r = page.navigate(resolvedNavUrl);
                        int code = r == null ? 0 : r.status();
                        stepOutcomes.add("NAVIGATE " + resolvedNavUrl + " -> HTTP " + code);
                        if (r != null && r.status() >= 400) {
                            return "Journey navigate returned HTTP " + r.status();
                        }
                    }
                    case "FILL" -> {
                        String resolved = resolvePlaywrightSelector(
                                page, step.selector(), action, healedLocators);
                        if (resolved == null) {
                            stepOutcomes.add("FAIL FILL " + step.selector());
                            return "Missing selector during FILL: " + step.selector();
                        }
                        page.fill(resolved, step.value() == null ? "" : step.value());
                        stepOutcomes.add("FILL " + resolved + " -> OK");
                    }
                    case "CLICK" -> {
                        String resolved = resolvePlaywrightSelector(
                                page, step.selector(), action, healedLocators);
                        if (resolved == null) {
                            stepOutcomes.add("FAIL CLICK " + step.selector());
                            return "Missing selector during CLICK: " + step.selector();
                        }
                        page.click(resolved);
                        try {
                            page.waitForLoadState(LoadState.DOMCONTENTLOADED);
                        } catch (RuntimeException ignored) {
                            // Synchronous in-page clicks do not trigger full navigation.
                        }
                        stepOutcomes.add("CLICK " + resolved + " -> OK");
                    }
                    case "WAIT_SELECTOR" -> {
                        String resolved = resolvePlaywrightSelector(
                                page, step.selector(), action, healedLocators);
                        if (resolved == null) {
                            stepOutcomes.add("FAIL WAIT_SELECTOR " + step.selector());
                            return "Timeout waiting for selector: " + step.selector();
                        }
                        page.waitForSelector(resolved);
                        stepOutcomes.add("WAIT_SELECTOR " + resolved + " -> OK");
                    }
                    case "SUBMIT" -> {
                        String sel = (step.selector() == null || step.selector().isBlank())
                                ? "button[type=submit], input[type=submit]"
                                : step.selector();
                        String resolved = resolvePlaywrightSelector(page, sel, action, healedLocators);
                        if (resolved == null) {
                            stepOutcomes.add("FAIL SUBMIT " + sel);
                            return "Missing submit selector: " + sel;
                        }
                        page.click(resolved);
                        try {
                            page.waitForLoadState(LoadState.DOMCONTENTLOADED);
                        } catch (RuntimeException ignored) {
                            // Synchronous form handlers may stay on same document.
                        }
                        stepOutcomes.add("SUBMIT " + resolved + " -> OK");
                    }
                    case "ASSERT_TEXT" -> {
                        String sel = (step.selector() == null || step.selector().isBlank()) ? "body" : step.selector();
                        String observed = page.innerText(sel);
                        String expected = step.expectedText() == null ? "" : step.expectedText();
                        if (observed == null || !observed.contains(expected)) {
                            stepOutcomes.add("FAIL ASSERT_TEXT '" + expected + "' on " + sel);
                            return "Journey assertion failed: expected '" + expected + "' inside " + sel;
                        }
                        stepOutcomes.add("ASSERT_TEXT '" + expected + "' -> OK");
                    }
                    default -> {
                        return "Unsupported journey step action: " + action;
                    }
                }
            }
            return null;
        }
        if (!autoMultiStep) {
            return null;
        }
        try {
            @SuppressWarnings("unchecked")
            List<String> hrefs = (List<String>) page.evaluate(
                    "() => Array.from(document.querySelectorAll('a[href]')).slice(0, 6)"
                            + ".map(a => a.getAttribute('href')).filter(Boolean)");
            int hops = 0;
            if (hrefs != null) {
                for (String rawHref : hrefs) {
                    if (hops >= 3) {
                        break;
                    }
                    if (rawHref.isBlank() || rawHref.startsWith("#")
                            || rawHref.toLowerCase(Locale.ROOT).startsWith("javascript:")) {
                        continue;
                    }
                    URI resolved = URI.create(baseUrl).resolve(rawHref.trim());
                    scopeValidator.accept(resolved.toString());
                    Response hop = page.navigate(resolved.toString());
                    int hopCode = hop == null ? 0 : hop.status();
                    stepOutcomes.add("AUTO_NAV " + resolved + " -> HTTP " + hopCode);
                    if (hopCode >= 500) {
                        return "Auto multi-step navigation to " + resolved + " returned HTTP " + hopCode;
                    }
                    hops++;
                }
            }
            if (hops > 0) {
                page.navigate(baseUrl);
            }
        } catch (RuntimeException ignored) {
            // Keep scoped auto-navigation safe if anchor targets out-of-scope origin or closes tab.
        }
        return null;
    }

    private static List<String> checkResponsiveViewports(Page page) {
        List<String> issues = new ArrayList<>();
        try {
            if (hasHorizontalOverflow(page)) {
                issues.add("Desktop viewport (1440px) has horizontal layout overflow");
            }
            page.setViewportSize(390, 844);
            if (hasHorizontalOverflow(page)) {
                issues.add("Mobile viewport (390px) has horizontal layout overflow");
            }
            page.setViewportSize(1440, 900);
        } catch (RuntimeException ignored) {
            // Keep audit resilient if target closes mid-evaluation.
        }
        return issues;
    }

    private static boolean hasHorizontalOverflow(Page page) {
        Object result = page.evaluate(
                "() => document.documentElement.scrollWidth > window.innerWidth + 2");
        return Boolean.TRUE.equals(result);
    }

    private UiProbeResult runHttpHtmlProbe(
            String targetUrl,
            Path screenshotOutputFile,
            List<UiJourneyStep> journeySteps,
            long startNanos,
            String note) {
        try {
            HttpResponse<byte[]> response = sendWithDualStackFallback(URI.create(targetUrl));
            int status = response.statusCode();
            String html = new String(response.body(), StandardCharsets.UTF_8);
            String title = extractTitle(html);
            int interactiveCount = countInteractive(html);
            AccessibilityAuditResult a11y = AccessibilityAnalyzer.analyzeIfLoaded(html, title, List.of());

            List<String> stepOutcomes = new ArrayList<>();
            stepOutcomes.add("HTTP_GET " + targetUrl + " -> HTTP " + status + " (" + truncate(note, 120) + ")");
            boolean journeyRequested = journeySteps != null && !journeySteps.isEmpty();
            if (journeyRequested) {
                stepOutcomes.add("SKIP_JOURNEY browser capture disabled; "
                        + journeySteps.size() + " interactive step(s) were not executed");
            }

            String savedLogPath = screenshotOutputFile != null
                    ? writeExecutionLog(
                            defaultArtifactPath(screenshotOutputFile, "-browser-log.json"),
                            targetUrl,
                            "HTTP_HTML_ONLY",
                            status,
                            List.of(),
                            List.of(),
                            List.of(),
                            stepOutcomes)
                    : null;

            long durationMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
            boolean httpOk = status >= 200 && status < 400;
            boolean passed = httpOk && !journeyRequested;
            String failure = !httpOk
                    ? "Target returned HTTP " + status
                    : (journeyRequested
                            ? "Browser capture disabled (enableBrowserCapture=false); "
                                    + journeySteps.size() + " journey step(s) could not run"
                            : null);
            String domDigest = SelfHealingLocatorSupport.computeDomDigest(html);
            String ariaSummary = SelfHealingLocatorSupport.buildAriaSummary(html, title);
            String failureCategory = UiFailureCategory.classify(passed, status, List.of(), failure, List.of());
            return new UiProbeResult(
                    targetUrl,
                    "HTTP_HTML_ONLY",
                    title,
                    status,
                    durationMs,
                    passed,
                    interactiveCount,
                    0,
                    null,
                    a11y,
                    List.of(),
                    failure,
                    null,
                    failureCategory,
                    List.of(),
                    domDigest,
                    ariaSummary,
                    List.of(),
                    null,
                    List.copyOf(stepOutcomes),
                    savedLogPath);
        } catch (IOException | InterruptedException ex) {
            if (ex instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            long durationMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
            String failureMsg = "UI HTTP inspection failed: " + summarizeThrowable(ex);
            return new UiProbeResult(
                    targetUrl,
                    "HTTP_HTML_ONLY",
                    "",
                    0,
                    durationMs,
                    false,
                    0,
                    0,
                    null,
                    null,
                    List.of(),
                    failureMsg,
                    null,
                    UiFailureCategory.INFRA_FLAKE,
                    List.of(),
                    null,
                    null);
        }
    }

    private static int evaluateDomInteractiveCount(Page page, String htmlFallback) {
        try {
            Object raw = page.evaluate(
                    "() => document.querySelectorAll('a,button,input,select,textarea').length");
            if (raw instanceof Number n) {
                return n.intValue();
            }
        } catch (RuntimeException ignored) {
            // Fall back to counting HTML markup controls if DOM evaluation detaches.
        }
        return countInteractive(htmlFallback);
    }

    private static String summarizeThrowable(Throwable ex) {
        String detail = ex.getMessage();
        if (detail == null || detail.isBlank()) {
            return ex.getCause() != null && ex.getCause().getMessage() != null
                    ? ex.getClass().getSimpleName() + ": " + ex.getCause().getMessage()
                    : ex.getClass().getSimpleName();
        }
        int nl = detail.indexOf('\n');
        String single = nl > 0 ? detail.substring(0, nl) : detail;
        return single.length() > 220 ? single.substring(0, 220) : single;
    }

    private static String resolvePlaywrightSelector(
            Page page,
            String rawSelector,
            String action,
            List<HealedLocatorEvent> healedLocators) {
        if (rawSelector == null || rawSelector.isBlank()) {
            return null;
        }
        String html = page.content();
        List<SelfHealingLocatorSupport.LocatorCandidate> candidates =
                SelfHealingLocatorSupport.buildCandidates(rawSelector, action, html);
        for (SelfHealingLocatorSupport.LocatorCandidate candidate : candidates) {
            try {
                if (page.locator(candidate.selector()).count() > 0) {
                    if (!"PRIMARY".equals(candidate.strategy())) {
                        healedLocators.add(new HealedLocatorEvent(
                                rawSelector,
                                candidate.selector(),
                                candidate.strategy(),
                                candidate.confidence(),
                                "Primary selector absent; resolved via " + candidate.strategy()));
                    }
                    return candidate.selector();
                }
            } catch (RuntimeException ignored) {
                // Skip invalid candidate selector syntax safely.
            }
        }
        return null;
    }

    private HttpResponse<byte[]> sendWithDualStackFallback(URI targetUri)
            throws IOException, InterruptedException {
        try {
            return sendHttpGet(targetUri);
        } catch (ConnectException primaryEx) {
            String host = targetUri.getHost();
            if (host == null || host.isBlank()) {
                throw primaryEx;
            }
            try {
                InetAddress[] resolved = InetAddress.getAllByName(host);
                if (resolved.length > 1) {
                    boolean primaryLoopback = resolved[0].isLoopbackAddress();
                    boolean primarySiteLocal = resolved[0].isSiteLocalAddress();
                    for (int i = 1; i < resolved.length; i++) {
                        InetAddress candidate = resolved[i];
                        if (candidate.isLinkLocalAddress()
                                || candidate.isAnyLocalAddress()
                                || candidate.isMulticastAddress()) {
                            continue;
                        }
                        if (candidate.isLoopbackAddress() && !primaryLoopback) {
                            continue;
                        }
                        if (candidate.isSiteLocalAddress() && !primaryLoopback && !primarySiteLocal) {
                            continue;
                        }
                        String hostAddr = candidate.getHostAddress();
                        int zoneIdx = hostAddr.indexOf('%');
                        if (zoneIdx >= 0) {
                            hostAddr = hostAddr.substring(0, zoneIdx);
                        }
                        String token = candidate instanceof Inet6Address ? "[" + hostAddr + "]" : hostAddr;
                        URI altUri = new URI(
                                targetUri.getScheme(),
                                targetUri.getUserInfo(),
                                token,
                                targetUri.getPort(),
                                targetUri.getPath(),
                                targetUri.getQuery(),
                                targetUri.getFragment());
                        try {
                            return sendHttpGet(altUri);
                        } catch (IOException ignored) {
                            // Try next resolved address.
                        }
                    }
                }
            } catch (UnknownHostException | URISyntaxException ignored) {
                // Propagate primary connection failure cleanly.
            }
            throw primaryEx;
        }
    }

    private HttpResponse<byte[]> sendHttpGet(URI uri) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(uri)
                .GET()
                .timeout(config.defaultTimeout())
                .header("User-Agent", "SentinelX-QA-UI-Probe/1.0")
                .build();
        return httpClient.send(request, HttpResponse.BodyHandlers.ofByteArray());
    }

    private static int countInteractive(String html) {
        if (html == null || html.isEmpty()) {
            return 0;
        }
        int count = 0;
        Matcher matcher = INTERACTIVE_PATTERN.matcher(html);
        while (matcher.find()) {
            count++;
        }
        return count;
    }

    private static String extractTitle(String html) {
        if (html == null) {
            return "";
        }
        Matcher matcher = TITLE_PATTERN.matcher(html);
        return matcher.find() ? matcher.group(1).trim() : "";
    }

    private static String buildFailureReason(int status, List<String> consoleErrors, List<String> networkFailures) {
        if (status < 200 || status >= 400) {
            return "UI navigation returned HTTP " + status;
        }
        if (!consoleErrors.isEmpty()) {
            return consoleErrors.size() + " browser console/page error(s): " + consoleErrors.getFirst();
        }
        if (!networkFailures.isEmpty()) {
            return networkFailures.size() + " network failure(s): " + networkFailures.getFirst();
        }
        return null;
    }

    private static String writeExecutionLog(
            Path outputFile,
            String targetUrl,
            String engineLabel,
            int status,
            List<String> consoleErrors,
            List<String> networkFailures,
            List<String> blockedOutOfScope,
            List<String> stepOutcomes) {
        if (outputFile == null) {
            return null;
        }
        try {
            ensureParentDirectory(outputFile);
            StringBuilder sb = new StringBuilder();
            sb.append("{\n");
            sb.append("  \"targetUrl\": ").append(jsonQuote(targetUrl)).append(",\n");
            sb.append("  \"engine\": ").append(jsonQuote(engineLabel)).append(",\n");
            sb.append("  \"httpStatus\": ").append(status).append(",\n");
            sb.append("  \"consoleErrors\": ").append(jsonStringArray(consoleErrors)).append(",\n");
            sb.append("  \"networkFailures\": ").append(jsonStringArray(networkFailures)).append(",\n");
            sb.append("  \"blockedOutOfScopeRequests\": ").append(jsonStringArray(blockedOutOfScope)).append(",\n");
            sb.append("  \"stepOutcomes\": ").append(jsonStringArray(stepOutcomes)).append("\n");
            sb.append("}\n");
            Files.writeString(outputFile, sb.toString(), StandardCharsets.UTF_8);
            return outputFile.toString();
        } catch (IOException ex) {
            return null;
        }
    }

    private static String jsonQuote(String raw) {
        if (raw == null) {
            return "null";
        }
        return "\"" + raw.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\r", " ").replace("\n", "\\n") + "\"";
    }

    private static String jsonStringArray(List<String> items) {
        if (items == null || items.isEmpty()) {
            return "[]";
        }
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            sb.append(jsonQuote(items.get(i)));
        }
        return sb.append("]").toString();
    }

    private static void ensureParentDirectory(Path path) {
        try {
            if (path.getParent() != null) {
                Files.createDirectories(path.getParent());
            }
        } catch (IOException ignored) {
            // Caller handles persistence errors on screenshot write.
        }
    }

    private static String truncate(String value, int maxLen) {
        if (value == null || value.isBlank()) {
            return "HTTP HTML inspection";
        }
        return value.length() <= maxLen ? value : value.substring(0, maxLen) + "...";
    }
}
