package com.sentinelx.qa.ui;

import com.microsoft.playwright.Browser;
import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.BrowserType;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.Playwright;
import com.microsoft.playwright.Response;
import com.microsoft.playwright.Route;
import com.microsoft.playwright.Tracing;
import com.microsoft.playwright.options.LoadState;
import java.awt.Color;
import java.awt.Font;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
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
import javax.imageio.ImageIO;

/**
 * Executes scoped Playwright UI inspections with PNG screenshot capture and deterministic HTTP DOM fallback.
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
            return runHttpDomFallback(
                    targetUrl,
                    screenshotOutputFile,
                    startNanos,
                    "Browser capture disabled; executed HTTP/1.1 DOM inspection");
        }
        try {
            return runWithPlaywright(
                    targetUrl, screenshotOutputFile, traceOutputFile, journeySteps, startNanos);
        } catch (Exception ex) {
            return runHttpDomFallback(targetUrl, screenshotOutputFile, startNanos, ex.getMessage());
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
            try (Browser browser = browserType.launch(launchOptions);
                    BrowserContext context = browser.newContext(
                            new Browser.NewContextOptions().setViewportSize(1440, 900))) {
                boolean recordTrace = traceOutputFile != null;
                if (recordTrace) {
                    ensureParentDirectory(traceOutputFile);
                    context.tracing().start(new Tracing.StartOptions()
                            .setScreenshots(true)
                            .setSnapshots(true)
                            .setSources(false));
                }
                Page page = context.newPage();
                page.setDefaultTimeout(Math.max(1_000, config.defaultTimeout().toMillis()));
                List<String> consoleErrors = new ArrayList<>();
                page.onConsoleMessage(msg -> {
                    if ("error".equalsIgnoreCase(msg.type())) {
                        consoleErrors.add(msg.text());
                    }
                });
                page.onPageError(consoleErrors::add);
                page.route("**/*", route -> {
                    String reqUrl = route.request().url();
                    if (reqUrl.startsWith("http://") || reqUrl.startsWith("https://")) {
                        try {
                            scopeValidator.accept(reqUrl);
                            route.resume();
                        } catch (RuntimeException ex) {
                            String rtype = route.request().resourceType();
                            if ("stylesheet".equals(rtype) || "font".equals(rtype) || "image".equals(rtype)) {
                                // Fulfill benign static subresources locally with 204 so zero external packets leave host
                                // and Chromium does not log spurious ERR_FAILED console noise.
                                route.fulfill(new Route.FulfillOptions().setStatus(204).setBody(""));
                            } else {
                                route.abort();
                            }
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

                String journeyFailure = executePlaywrightJourney(
                        page, targetUrl, journeySteps, config.executeMultiStepJourney(), scopeValidator);

                List<String> viewportIssues = checkResponsiveViewports(page);
                String title = page.title();
                String html = page.content();
                int interactiveCount = countInteractive(html);
                AccessibilityAuditResult a11y = AccessibilityAnalyzer.analyze(html, title, viewportIssues);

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

                long durationMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
                boolean passed = status >= 200 && status < 400 && consoleErrors.isEmpty() && journeyFailure == null;
                String failureReason = journeyFailure != null
                        ? journeyFailure
                        : buildFailureReason(status, consoleErrors);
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
                        savedTracePath);
            }
        }
    }

    private static Path defaultTracePath(Path screenshotFile) {
        String name = screenshotFile.getFileName().toString();
        String stem = name.endsWith(".png") ? name.substring(0, name.length() - 4) : name;
        return screenshotFile.resolveSibling(stem + "-trace.zip");
    }

    private static String executePlaywrightJourney(
            Page page,
            String baseUrl,
            List<UiJourneyStep> steps,
            boolean autoMultiStep,
            Consumer<String> scopeValidator) {
        if (steps != null && !steps.isEmpty()) {
            for (UiJourneyStep step : steps) {
                if (step == null || step.action() == null) {
                    continue;
                }
                String action = step.action().trim().toUpperCase(Locale.ROOT);
                switch (action) {
                    case "NAVIGATE" -> {
                        scopeValidator.accept(step.value());
                        Response r = page.navigate(step.value());
                        if (r != null && r.status() >= 400) {
                            return "Journey navigate returned HTTP " + r.status();
                        }
                    }
                    case "FILL" -> page.fill(step.selector(), step.value() == null ? "" : step.value());
                    case "CLICK" -> page.click(step.selector());
                    case "WAIT_SELECTOR" -> page.waitForSelector(step.selector());
                    case "SUBMIT" -> {
                        String sel = (step.selector() == null || step.selector().isBlank())
                                ? "button[type=submit], input[type=submit]"
                                : step.selector();
                        page.click(sel);
                    }
                    case "ASSERT_TEXT" -> {
                        String sel = (step.selector() == null || step.selector().isBlank()) ? "body" : step.selector();
                        String observed = page.innerText(sel);
                        String expected = step.expectedText() == null ? "" : step.expectedText();
                        if (observed == null || !observed.contains(expected)) {
                            return "Journey assertion failed: expected '" + expected + "' inside " + sel;
                        }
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
            Object hrefObj = page.evaluate(
                    "() => { const a = document.querySelector('a[href]'); return a ? a.getAttribute('href') : null; }");
            if (hrefObj instanceof String rawHref && !rawHref.isBlank() && !rawHref.startsWith("#")
                    && !rawHref.toLowerCase(Locale.ROOT).startsWith("javascript:")) {
                URI resolved = URI.create(baseUrl).resolve(rawHref.trim());
                scopeValidator.accept(resolved.toString());
                Response hop = page.navigate(resolved.toString());
                if (hop != null && hop.status() >= 500) {
                    return "Auto multi-step navigation to " + resolved + " returned HTTP " + hop.status();
                }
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

    private UiProbeResult runHttpDomFallback(
            String targetUrl,
            Path screenshotOutputFile,
            long startNanos,
            String playwrightNote) {
        try {
            HttpResponse<byte[]> response = sendWithDualStackFallback(URI.create(targetUrl));
            int status = response.statusCode();
            String html = new String(response.body(), StandardCharsets.UTF_8);
            String title = extractTitle(html);
            int interactiveCount = countInteractive(html);
            AccessibilityAuditResult a11y = AccessibilityAnalyzer.analyze(html, title);

            String savedPath = null;
            if (screenshotOutputFile != null) {
                savedPath = writeDiagnosticScreenshot(
                        screenshotOutputFile,
                        targetUrl,
                        title,
                        status,
                        a11y.score(),
                        playwrightNote);
            }

            long durationMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
            boolean passed = status >= 200 && status < 400;
            String failure = passed ? null : "Target returned HTTP " + status;
            return new UiProbeResult(
                    targetUrl,
                    "HTTP_DOM_FALLBACK",
                    title,
                    status,
                    durationMs,
                    passed,
                    interactiveCount,
                    0,
                    savedPath,
                    a11y,
                    List.of(),
                    failure);
        } catch (IOException | InterruptedException ex) {
            if (ex instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            long durationMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
            String detail = ex.getMessage();
            if (detail == null || detail.isBlank()) {
                detail = ex.getCause() != null && ex.getCause().getMessage() != null
                        ? ex.getClass().getSimpleName() + ": " + ex.getCause().getMessage()
                        : ex.getClass().getSimpleName();
            }
            return new UiProbeResult(
                    targetUrl,
                    "HTTP_DOM_FALLBACK",
                    "",
                    0,
                    durationMs,
                    false,
                    0,
                    0,
                    null,
                    AccessibilityAnalyzer.analyze("", null),
                    List.of(),
                    "UI inspection failed: " + detail);
        }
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

    private static String buildFailureReason(int status, List<String> consoleErrors) {
        if (status < 200 || status >= 400) {
            return "UI navigation returned HTTP " + status;
        }
        if (!consoleErrors.isEmpty()) {
            return consoleErrors.size() + " browser console/page error(s): " + consoleErrors.getFirst();
        }
        return null;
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

    private static String writeDiagnosticScreenshot(
            Path outputFile,
            String targetUrl,
            String title,
            int status,
            int a11yScore,
            String note) {
        try {
            ensureParentDirectory(outputFile);
            BufferedImage img = new BufferedImage(960, 420, BufferedImage.TYPE_INT_RGB);
            Graphics2D g = img.createGraphics();
            g.setColor(new Color(10, 13, 16));
            g.fillRect(0, 0, 960, 420);
            g.setColor(new Color(163, 230, 53));
            g.setFont(new Font("Monospaced", Font.BOLD, 20));
            g.drawString("SENTINELX QA AUTOMATION ENGINE // DOM SNAPSHOT", 32, 48);
            g.setColor(new Color(226, 232, 240));
            g.setFont(new Font("Monospaced", Font.PLAIN, 15));
            g.drawString("TARGET : " + targetUrl, 32, 102);
            g.drawString("TITLE  : " + (title.isBlank() ? "(untitled)" : title), 32, 134);
            g.drawString("HTTP   : " + status + "   |   A11Y SCORE: " + a11yScore + "/100", 32, 166);
            g.setColor(new Color(139, 152, 165));
            g.drawString("NOTE   : " + truncate(note, 78), 32, 214);
            g.dispose();
            ImageIO.write(img, "png", outputFile.toFile());
            return outputFile.toString();
        } catch (IOException ex) {
            return null;
        }
    }

    private static String truncate(String value, int maxLen) {
        if (value == null || value.isBlank()) {
            return "Headless DOM fallback capture";
        }
        return value.length() <= maxLen ? value : value.substring(0, maxLen) + "...";
    }
}
