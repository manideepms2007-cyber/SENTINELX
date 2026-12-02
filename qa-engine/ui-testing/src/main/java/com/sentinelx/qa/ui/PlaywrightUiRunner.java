package com.sentinelx.qa.ui;

import com.microsoft.playwright.Browser;
import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.BrowserType;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.Playwright;
import com.microsoft.playwright.Response;
import java.awt.Color;
import java.awt.Font;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.net.URI;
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
        scopeValidator.accept(targetUrl);
        long startNanos = System.nanoTime();
        try {
            return runWithPlaywright(targetUrl, screenshotOutputFile, startNanos);
        } catch (RuntimeException ex) {
            return runHttpDomFallback(targetUrl, screenshotOutputFile, startNanos, ex.getMessage());
        }
    }

    private UiProbeResult runWithPlaywright(String targetUrl, Path screenshotOutputFile, long startNanos) {
        String channel = "edge".equalsIgnoreCase(config.browser()) ? "msedge" : "chrome";
        Playwright.CreateOptions createOptions = new Playwright.CreateOptions()
                .setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD", "1"));
        try (Playwright playwright = Playwright.create(createOptions)) {
            BrowserType.LaunchOptions launchOptions = new BrowserType.LaunchOptions()
                    .setHeadless(config.headless())
                    .setChannel(channel);
            try (Browser browser = playwright.chromium().launch(launchOptions);
                    BrowserContext context = browser.newContext(
                            new Browser.NewContextOptions().setViewportSize(1440, 900))) {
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
                            route.abort();
                        }
                    } else {
                        route.resume();
                    }
                });

                Response navResponse = page.navigate(targetUrl);
                int status = navResponse == null ? 0 : navResponse.status();
                String title = page.title();
                String html = page.content();
                int interactiveCount = countInteractive(html);
                AccessibilityAuditResult a11y = AccessibilityAnalyzer.analyze(html, title);

                String savedPath = null;
                if (screenshotOutputFile != null) {
                    ensureParentDirectory(screenshotOutputFile);
                    page.screenshot(new Page.ScreenshotOptions().setPath(screenshotOutputFile).setFullPage(true));
                    savedPath = screenshotOutputFile.toString();
                }

                long durationMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
                boolean passed = status >= 200 && status < 400 && consoleErrors.isEmpty();
                String failureReason = buildFailureReason(status, consoleErrors);
                return new UiProbeResult(
                        targetUrl,
                        "PLAYWRIGHT_" + channel.toUpperCase(Locale.ROOT),
                        title,
                        status,
                        durationMs,
                        passed,
                        interactiveCount,
                        consoleErrors.size(),
                        savedPath,
                        a11y,
                        List.copyOf(consoleErrors),
                        failureReason);
            }
        }
    }

    private UiProbeResult runHttpDomFallback(
            String targetUrl,
            Path screenshotOutputFile,
            long startNanos,
            String playwrightNote) {
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(targetUrl))
                    .GET()
                    .timeout(config.defaultTimeout())
                    .header("User-Agent", "SentinelX-QA-UI-Probe/1.0")
                    .build();
            HttpResponse<byte[]> response = httpClient.send(request, HttpResponse.BodyHandlers.ofByteArray());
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
