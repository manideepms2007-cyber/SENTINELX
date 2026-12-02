package com.sentinelx.orchestration;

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
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.imageio.ImageIO;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Executes scoped HTTP, UI DOM, performance, accessibility, and screenshot probes for Phase 4 QA runs.
 */
@Component
public class QaProbeExecutor {

    private static final Pattern HTML_LANG_PATTERN =
            Pattern.compile("<html\\b[^>]*\\blang\\s*=\\s*['\"][^'\"]+['\"]", Pattern.CASE_INSENSITIVE);
    private static final Pattern TITLE_PATTERN =
            Pattern.compile("<title\\b[^>]*>(.*?)</title>", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    private static final Pattern H1_PATTERN =
            Pattern.compile("<h1\\b[^>]*>", Pattern.CASE_INSENSITIVE);
    private static final Pattern VIEWPORT_PATTERN =
            Pattern.compile("<meta\\b[^>]*name\\s*=\\s*['\"]viewport['\"][^>]*>", Pattern.CASE_INSENSITIVE);
    private static final Pattern IMG_PATTERN =
            Pattern.compile("<img\\b([^>]*)>", Pattern.CASE_INSENSITIVE);
    private static final Pattern ALT_PATTERN =
            Pattern.compile("\\balt\\s*=\\s*['\"][^'\"]*['\"]", Pattern.CASE_INSENSITIVE);
    private static final Pattern INPUT_PATTERN =
            Pattern.compile("<(input|select|textarea)\\b([^>]*)>", Pattern.CASE_INSENSITIVE);
    private static final Pattern LABEL_PATTERN =
            Pattern.compile("\\b(aria-label|aria-labelledby|title)\\s*=\\s*['\"][^'\"]+['\"]",
                    Pattern.CASE_INSENSITIVE);
    private static final Pattern ID_PATTERN =
            Pattern.compile("\\bid\\s*=\\s*['\"]([^'\"]+)['\"]", Pattern.CASE_INSENSITIVE);
    private static final Pattern HIDDEN_PATTERN =
            Pattern.compile("\\btype\\s*=\\s*['\"]hidden['\"]", Pattern.CASE_INSENSITIVE);

    private final Path screenshotRootDir;
    private final HttpClient httpClient;

    public QaProbeExecutor(
            @Value("${sentinelx.qa.screenshot-dir:reports/qa/screenshots}") String screenshotRootDir) {
        this.screenshotRootDir = Path.of(screenshotRootDir).toAbsolutePath().normalize();
        this.httpClient = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public Path getScreenshotRootDir() {
        return screenshotRootDir;
    }

    /**
     * Executes all applicable Phase 4 checks against an already scope-authorized target.
     */
    public ProbeBatchOutcome executeProbes(
            String assessmentKey,
            String mode,
            String rawTargetUrl,
            Set<String> categories,
            long p95BudgetMs,
            boolean captureScreenshot,
            boolean enableBrowserCapture,
            String parentAssessmentKey) {
        long batchStart = System.currentTimeMillis();
        List<ExecutedCheck> checks = new ArrayList<>();
        List<DetectedDefect> defects = new ArrayList<>();
        long p95LatencyMs = 0L;
        int accessibilityScore = 100;

        boolean hasHttpTarget = rawTargetUrl != null
                && (rawTargetUrl.toLowerCase(Locale.ROOT).startsWith("http://")
                || rawTargetUrl.toLowerCase(Locale.ROOT).startsWith("https://"));

        if ("WHITE_BOX".equals(mode) || !hasHttpTarget) {
            checks.add(new ExecutedCheck(
                    "QA-SCOPE-INFO",
                    "White-box repository checks scheduled for Phase 5 SAST/SCA worker",
                    "SECURITY_QA",
                    "P2",
                    "SKIPPED",
                    1L,
                    "CONTROL_PLANE",
                    null,
                    null));
            return new ProbeBatchOutcome(0, 0, 1, 1L, 0L, 100, checks, defects);
        }

        HttpSample primary = fetchOnce(rawTargetUrl);
        DomAnalysis dom = analyzeHtml(primary.body(), primary.headers(), primary.statusCode());
        accessibilityScore = dom.accessibilityScore();

        String screenshotFileName = null;
        if (captureScreenshot && (categories.contains("UI_TESTING") || categories.contains("FUNCTIONAL_QA"))) {
            screenshotFileName = capturePngEvidence(
                    assessmentKey,
                    rawTargetUrl,
                    dom.title(),
                    primary.statusCode(),
                    dom.accessibilityScore(),
                    primary.error(),
                    enableBrowserCapture);
        }

        if (categories.contains("FUNCTIONAL_QA")) {
            boolean ok = primary.error() == null && primary.statusCode() >= 200 && primary.statusCode() < 400;
            String failReason = ok ? null : describeHttpFailure(primary);
            checks.add(new ExecutedCheck(
                    "QA-FUNC-01",
                    "Functional endpoint reachability and non-error HTTP response",
                    "UI",
                    "P0",
                    ok ? "PASSED" : "FAILED",
                    primary.durationMs(),
                    "JAVA_HTTP_CLIENT",
                    failReason,
                    screenshotFileName));
            if (!ok) {
                defects.add(new DetectedDefect(
                        "Functional availability probe failed on " + rawTargetUrl,
                        failReason,
                        primary.statusCode() == 0 || primary.statusCode() >= 500 ? "CRITICAL" : "HIGH",
                        "QA-FUNC-01"));
            }
        }

        if (categories.contains("UI_TESTING")) {
            boolean uiOk = primary.error() == null && primary.statusCode() >= 200 && primary.statusCode() < 400
                    && !primary.body().isBlank();
            String failReason = uiOk
                    ? null
                    : (primary.error() != null ? primary.error() : "Empty or error UI document HTTP " + primary.statusCode());
            checks.add(new ExecutedCheck(
                    "QA-UI-01",
                    "UI DOM structure verification and screenshot evidence capture",
                    "UI",
                    "P0",
                    uiOk ? "PASSED" : "FAILED",
                    primary.durationMs(),
                    enableBrowserCapture ? "CHROME_EDGE_OR_DOM" : "HTTP_DOM_INSPECTOR",
                    failReason,
                    screenshotFileName));
            if (!uiOk) {
                defects.add(new DetectedDefect(
                        "UI render check failed on " + rawTargetUrl,
                        failReason,
                        "HIGH",
                        "QA-UI-01"));
            }
        }

        if (categories.contains("ACCESSIBILITY_TESTING")) {
            boolean a11yOk = primary.error() == null && dom.accessibilityScore() >= 80;
            String failReason = primary.error() != null
                    ? primary.error()
                    : (dom.a11yFindings().isEmpty() ? null : String.join("; ", dom.a11yFindings()));
            checks.add(new ExecutedCheck(
                    "QA-A11Y-01",
                    "WCAG accessibility compliance check (lang, title, h1, alt, labels)",
                    "UI",
                    "P1",
                    a11yOk ? "PASSED" : "FAILED",
                    Math.max(1L, primary.durationMs()),
                    "A11Y_DOM_PROBE",
                    failReason,
                    screenshotFileName));
            if (!a11yOk && primary.error() == null) {
                defects.add(new DetectedDefect(
                        "Accessibility score " + dom.accessibilityScore() + "/100 below 80 threshold",
                        failReason == null ? "DOM missing accessibility attributes" : failReason,
                        dom.accessibilityScore() < 50 ? "HIGH" : "MEDIUM",
                        "QA-A11Y-01"));
            }
        }

        if (categories.contains("COMPATIBILITY_TESTING")) {
            boolean compatOk = primary.error() == null && dom.compatFindings().isEmpty();
            String failReason = primary.error() != null
                    ? primary.error()
                    : (dom.compatFindings().isEmpty() ? null : String.join("; ", dom.compatFindings()));
            checks.add(new ExecutedCheck(
                    "QA-COMPAT-01",
                    "Cross-browser DOCTYPE, UTF-8 charset, and responsive viewport check",
                    "UI",
                    "P2",
                    compatOk ? "PASSED" : "FAILED",
                    Math.max(1L, primary.durationMs()),
                    "COMPAT_PROBE",
                    failReason,
                    screenshotFileName));
            if (!compatOk && primary.error() == null) {
                defects.add(new DetectedDefect(
                        "Browser compatibility metadata gaps detected",
                        failReason == null ? "Missing DOCTYPE or responsive viewport" : failReason,
                        "LOW",
                        "QA-COMPAT-01"));
            }
        }

        if (categories.contains("API_TESTING")) {
            boolean apiOk = primary.error() == null && primary.statusCode() >= 200 && primary.statusCode() < 400;
            String failReason = apiOk ? null : describeHttpFailure(primary);
            checks.add(new ExecutedCheck(
                    "QA-API-01",
                    "REST HTTP GET contract, status code, and payload check",
                    "API",
                    "P0",
                    apiOk ? "PASSED" : "FAILED",
                    primary.durationMs(),
                    "REST_HTTP_PROBE",
                    failReason,
                    null));
            if (!apiOk) {
                defects.add(new DetectedDefect(
                        "API probe failure on " + rawTargetUrl,
                        failReason,
                        primary.statusCode() == 0 || primary.statusCode() >= 500 ? "CRITICAL" : "HIGH",
                        "QA-API-01"));
            }
        }

        if (categories.contains("PERFORMANCE_TESTING")) {
            List<Long> samples = new ArrayList<>(3);
            int perfFailures = 0;
            for (int i = 0; i < 3; i++) {
                HttpSample sample = fetchOnce(rawTargetUrl);
                samples.add(sample.durationMs());
                if (sample.error() != null || sample.statusCode() >= 500) {
                    perfFailures++;
                }
            }
            Collections.sort(samples);
            p95LatencyMs = samples.get(samples.size() - 1);
            long avgMs = Math.round(samples.stream().mapToLong(Long::longValue).average().orElse(0.0));
            boolean perfOk = perfFailures == 0 && p95LatencyMs <= p95BudgetMs;
            String failReason = perfFailures > 0
                    ? perfFailures + " of 3 latency probes failed"
                    : (p95LatencyMs > p95BudgetMs
                            ? "p95 latency " + p95LatencyMs + "ms exceeded " + p95BudgetMs + "ms budget"
                            : null);
            checks.add(new ExecutedCheck(
                    "QA-PERF-01",
                    "3-sample p95 HTTP latency threshold verification (<= " + p95BudgetMs + "ms)",
                    "REGRESSION",
                    "P1",
                    perfOk ? "PASSED" : "FAILED",
                    Math.max(1L, avgMs),
                    "PERF_SAMPLER",
                    failReason,
                    null));
            if (!perfOk) {
                defects.add(new DetectedDefect(
                        "Performance latency threshold exceeded (" + p95LatencyMs + "ms)",
                        failReason == null ? "Latency budget exceeded" : failReason,
                        "MEDIUM",
                        "QA-PERF-01"));
            }
        }

        if (categories.contains("CONFIGURATION_TESTING") || categories.contains("SECURITY_TESTING")) {
            List<String> missingHeaders = new ArrayList<>();
            if (primary.headers().firstValue("x-content-type-options").isEmpty()) {
                missingHeaders.add("X-Content-Type-Options");
            }
            if (primary.headers().firstValue("x-frame-options").isEmpty()
                    && primary.headers().firstValue("content-security-policy").isEmpty()) {
                missingHeaders.add("X-Frame-Options/CSP");
            }
            boolean hdrOk = primary.error() == null && missingHeaders.isEmpty();
            String failReason = primary.error() != null
                    ? primary.error()
                    : (missingHeaders.isEmpty() ? null : "Missing hardening header(s): " + String.join(", ", missingHeaders));
            checks.add(new ExecutedCheck(
                    "QA-CFG-01",
                    "Baseline HTTP hardening header inspection (passive configuration check)",
                    "SECURITY_QA",
                    "P2",
                    hdrOk ? "PASSED" : "FAILED",
                    1L,
                    "HEADER_INSPECTOR",
                    failReason,
                    null));
            if (!hdrOk && primary.error() == null) {
                defects.add(new DetectedDefect(
                        "Missing baseline HTTP security headers",
                        failReason,
                        "LOW",
                        "QA-CFG-01"));
            }
        }

        if (categories.contains("DEPENDENCY_TESTING")) {
            checks.add(new ExecutedCheck(
                    "QA-SCA-INFO",
                    "Dependency SCA scan reserved for Phase 5 Trivy/Semgrep worker",
                    "SECURITY_QA",
                    "P2",
                    "SKIPPED",
                    1L,
                    "CONTROL_PLANE",
                    null,
                    null));
        }

        if (categories.contains("REGRESSION_TESTING")) {
            long failedSoFar = checks.stream().filter(c -> "FAILED".equals(c.status())).count();
            boolean regOk = failedSoFar == 0;
            String regNotes = regOk
                    ? (parentAssessmentKey != null ? "Retest verified clean vs " + parentAssessmentKey : null)
                    : failedSoFar + " executed check(s) failed in regression gate";
            checks.add(new ExecutedCheck(
                    "QA-REG-01",
                    "Automated regression gate across Phase 4 QA checks",
                    "REGRESSION",
                    "P0",
                    regOk ? "PASSED" : "FAILED",
                    1L,
                    "REGRESSION_GATE",
                    regNotes,
                    null));
        }

        int passedCount = (int) checks.stream().filter(c -> "PASSED".equals(c.status())).count();
        int failedCount = (int) checks.stream().filter(c -> "FAILED".equals(c.status())).count();
        int skippedCount = (int) checks.stream().filter(c -> "SKIPPED".equals(c.status())).count();
        long totalDuration = Math.max(1L, System.currentTimeMillis() - batchStart);
        return new ProbeBatchOutcome(
                passedCount,
                failedCount,
                skippedCount,
                totalDuration,
                p95LatencyMs,
                accessibilityScore,
                List.copyOf(checks),
                List.copyOf(defects));
    }

    private HttpSample fetchOnce(String targetUrl) {
        long startNanos = System.nanoTime();
        URI targetUri;
        try {
            targetUri = URI.create(targetUrl);
        } catch (IllegalArgumentException ex) {
            return errorSample(startNanos, ex);
        }

        try {
            return sendHttpGet(targetUri, startNanos);
        } catch (ConnectException connectEx) {
            Optional<HttpSample> fallback = tryAlternateResolvedAddresses(targetUri, startNanos);
            if (fallback.isPresent()) {
                return fallback.get();
            }
            return errorSample(startNanos, connectEx);
        } catch (IOException | InterruptedException ex) {
            if (ex instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return errorSample(startNanos, ex);
        }
    }

    private HttpSample sendHttpGet(URI targetUri, long startNanos) throws IOException, InterruptedException {
        HttpRequest req = HttpRequest.newBuilder(targetUri)
                .GET()
                .timeout(Duration.ofSeconds(6))
                .header("User-Agent", "SentinelX-ControlPlane-QA/1.0")
                .build();
        HttpResponse<byte[]> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofByteArray());
        long ms = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
        String body = new String(resp.body(), StandardCharsets.UTF_8);
        return new HttpSample(resp.statusCode(), ms, body, resp.headers(), null);
    }

    private Optional<HttpSample> tryAlternateResolvedAddresses(URI targetUri, long startNanos) {
        String host = targetUri.getHost();
        if (host == null || host.isBlank()) {
            return Optional.empty();
        }
        try {
            InetAddress[] resolved = InetAddress.getAllByName(host);
            if (resolved.length <= 1) {
                return Optional.empty();
            }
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
                String hostAddr = stripIpv6Zone(candidate.getHostAddress());
                String hostToken = candidate instanceof Inet6Address ? "[" + hostAddr + "]" : hostAddr;
                URI altUri = new URI(
                        targetUri.getScheme(),
                        targetUri.getUserInfo(),
                        hostToken,
                        targetUri.getPort(),
                        targetUri.getPath(),
                        targetUri.getQuery(),
                        targetUri.getFragment());
                try {
                    return Optional.of(sendHttpGet(altUri, startNanos));
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    return Optional.empty();
                } catch (IOException ignored) {
                    // Try remaining resolved addresses before failing closed.
                }
            }
        } catch (IOException | URISyntaxException ignored) {
            return Optional.empty();
        }
        return Optional.empty();
    }

    private static String stripIpv6Zone(String address) {
        int zoneIdx = address.indexOf('%');
        return zoneIdx >= 0 ? address.substring(0, zoneIdx) : address;
    }

    private static HttpSample errorSample(long startNanos, Throwable ex) {
        long ms = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
        return new HttpSample(0, ms, "", HttpHeaders.of(Collections.emptyMap(), (a, b) -> true),
                "HTTP probe error: " + describeThrowable(ex));
    }

    private static String describeThrowable(Throwable ex) {
        String msg = ex.getMessage();
        if (msg != null && !msg.isBlank()) {
            return msg;
        }
        Throwable cause = ex.getCause();
        if (cause != null && cause.getMessage() != null && !cause.getMessage().isBlank()) {
            return ex.getClass().getSimpleName() + ": " + cause.getMessage();
        }
        return ex.getClass().getSimpleName();
    }

    private static String describeHttpFailure(HttpSample sample) {
        if (sample.error() != null) {
            return sample.error();
        }
        return "Endpoint returned unexpected HTTP " + sample.statusCode();
    }

    private static DomAnalysis analyzeHtml(String html, HttpHeaders headers, int statusCode) {
        String source = html == null ? "" : html;
        String lower = source.toLowerCase(Locale.ROOT);
        Optional<String> contentTypeOpt = headers.firstValue("content-type");
        boolean isJsonOnly = contentTypeOpt.map(v -> v.toLowerCase(Locale.ROOT).contains("application/json"))
                .orElse(false) && !lower.contains("<html");

        String title = "";
        Matcher titleMatcher = TITLE_PATTERN.matcher(source);
        if (titleMatcher.find()) {
            title = titleMatcher.group(1).trim();
        }

        if (isJsonOnly) {
            return new DomAnalysis("JSON API Response", 100, List.of(), List.of());
        }

        boolean hasLang = HTML_LANG_PATTERN.matcher(source).find();
        boolean hasTitle = !title.isEmpty();
        boolean hasH1 = H1_PATTERN.matcher(source).find();
        boolean hasViewport = VIEWPORT_PATTERN.matcher(source).find();
        boolean hasDoctype = lower.contains("<!doctype html");

        int missingAlt = 0;
        Matcher imgMatcher = IMG_PATTERN.matcher(source);
        while (imgMatcher.find()) {
            if (!ALT_PATTERN.matcher(imgMatcher.group(1)).find()) {
                missingAlt++;
            }
        }

        int unlabeledInputs = 0;
        Matcher inputMatcher = INPUT_PATTERN.matcher(source);
        while (inputMatcher.find()) {
            String attrs = inputMatcher.group(2);
            if (HIDDEN_PATTERN.matcher(attrs).find()) {
                continue;
            }
            boolean hasLabel = LABEL_PATTERN.matcher(attrs).find();
            if (!hasLabel) {
                Matcher idMatcher = ID_PATTERN.matcher(attrs);
                if (idMatcher.find()) {
                    String quotedId = Pattern.quote(idMatcher.group(1));
                    hasLabel = Pattern.compile("<label\\b[^>]*\\bfor\\s*=\\s*['\"]" + quotedId + "['\"]",
                            Pattern.CASE_INSENSITIVE).matcher(source).find();
                }
            }
            if (!hasLabel) {
                unlabeledInputs++;
            }
        }

        List<String> a11yFindings = new ArrayList<>();
        int score = 100;
        if (!hasLang) {
            score -= 20;
            a11yFindings.add("Missing <html lang> attribute");
        }
        if (!hasTitle) {
            score -= 20;
            a11yFindings.add("Missing <title> tag");
        }
        if (!hasH1 && statusCode > 0 && !source.contains("id=\"root\"")) {
            score -= 10;
            a11yFindings.add("Missing primary <h1> heading");
        }
        if (missingAlt > 0) {
            score -= Math.min(25, missingAlt * 10);
            a11yFindings.add(missingAlt + " image(s) missing alt attribute");
        }
        if (unlabeledInputs > 0) {
            score -= Math.min(25, unlabeledInputs * 10);
            a11yFindings.add(unlabeledInputs + " unlabeled form input(s)");
        }

        List<String> compatFindings = new ArrayList<>();
        if (!hasDoctype) {
            compatFindings.add("Missing <!DOCTYPE html> declaration");
        }
        if (!hasViewport) {
            compatFindings.add("Missing responsive viewport meta tag");
        }

        return new DomAnalysis(title, Math.max(0, score), List.copyOf(a11yFindings), List.copyOf(compatFindings));
    }

    private String capturePngEvidence(
            String assessmentKey,
            String targetUrl,
            String title,
            int statusCode,
            int a11yScore,
            String probeError,
            boolean enableBrowserCapture) {
        String safeFile = assessmentKey + "-ui.png";
        Path assessmentDir = screenshotRootDir.resolve(assessmentKey).normalize();
        Path outputFile = assessmentDir.resolve(safeFile).normalize();
        if (!outputFile.startsWith(screenshotRootDir)) {
            return null;
        }

        try {
            Files.createDirectories(assessmentDir);
            if (enableBrowserCapture && tryHeadlessBrowserScreenshot(targetUrl, outputFile)) {
                return safeFile;
            }
            BufferedImage img = new BufferedImage(960, 400, BufferedImage.TYPE_INT_RGB);
            Graphics2D g = img.createGraphics();
            g.setColor(new Color(10, 13, 16));
            g.fillRect(0, 0, 960, 400);
            g.setColor(new Color(163, 230, 53));
            g.setFont(new Font("Monospaced", Font.BOLD, 18));
            g.drawString("SENTINELX QA ENGINE // LIVE TARGET TELEMETRY SNAPSHOT", 28, 44);
            g.setColor(new Color(226, 232, 240));
            g.setFont(new Font("Monospaced", Font.PLAIN, 14));
            g.drawString("ASSESSMENT : " + assessmentKey, 28, 92);
            g.drawString("TARGET URL : " + targetUrl, 28, 124);
            g.drawString("PAGE TITLE : " + (title == null || title.isBlank() ? "(none)" : title), 28, 156);
            g.drawString("HTTP CODE  : " + statusCode + "   |   A11Y SCORE: " + a11yScore + "/100", 28, 188);
            if (probeError != null && !probeError.isBlank()) {
                g.setColor(new Color(248, 113, 113));
                g.drawString("ERROR      : " + truncate(probeError, 82), 28, 224);
            } else {
                g.setColor(new Color(139, 152, 165));
                g.drawString("STATUS     : Scoped HTTP/DOM snapshot recorded", 28, 224);
            }
            g.dispose();
            ImageIO.write(img, "png", outputFile.toFile());
            return safeFile;
        } catch (IOException ex) {
            return null;
        }
    }

    private static boolean tryHeadlessBrowserScreenshot(String targetUrl, Path outputFile) {
        String browserBinary = findLocalBrowserBinary();
        if (browserBinary == null) {
            return false;
        }
        Path tempProfile = null;
        Process process = null;
        try {
            tempProfile = Files.createTempDirectory("sentinelx-chrome-qa-");
            ProcessBuilder pb = new ProcessBuilder(
                    browserBinary,
                    "--headless=new",
                    "--disable-gpu",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--window-size=1440,900",
                    "--user-data-dir=" + tempProfile.toAbsolutePath(),
                    "--screenshot=" + outputFile.toAbsolutePath(),
                    targetUrl);
            pb.redirectErrorStream(true);
            process = pb.start();
            boolean finished = process.waitFor(8, TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                return false;
            }
            return process.exitValue() == 0 && Files.exists(outputFile) && Files.size(outputFile) > 512L;
        } catch (IOException | InterruptedException ex) {
            if (ex instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return false;
        } finally {
            if (process != null && process.isAlive()) {
                process.destroyForcibly();
            }
            if (tempProfile != null) {
                deleteQuietly(tempProfile);
            }
        }
    }

    private static String findLocalBrowserBinary() {
        List<String> candidates = List.of(
                "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
                "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
                "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
                "/usr/bin/chromium",
                "/usr/bin/google-chrome");
        for (String candidate : candidates) {
            if (Files.isRegularFile(Path.of(candidate))) {
                return candidate;
            }
        }
        return null;
    }

    private static void deleteQuietly(Path directory) {
        try (var stream = Files.walk(directory)) {
            stream.sorted((a, b) -> b.compareTo(a)).forEach(p -> p.toFile().delete());
        } catch (IOException ignored) {
            // Best effort cleanup for headless browser temporary profile.
        }
    }

    private static String truncate(String text, int maxLen) {
        return text.length() <= maxLen ? text : text.substring(0, maxLen) + "...";
    }

    private record HttpSample(
            int statusCode,
            long durationMs,
            String body,
            HttpHeaders headers,
            String error) {
    }

    private record DomAnalysis(
            String title,
            int accessibilityScore,
            List<String> a11yFindings,
            List<String> compatFindings) {
    }

    public record ExecutedCheck(
            String caseKey,
            String title,
            String suiteType,
            String priority,
            String status,
            long durationMs,
            String browserOrClient,
            String failureReason,
            String screenshotFileName) {
    }

    public record DetectedDefect(
            String title,
            String description,
            String severity,
            String caseKey) {
    }

    public record ProbeBatchOutcome(
            int passedCount,
            int failedCount,
            int skippedCount,
            long totalDurationMs,
            long p95LatencyMs,
            int accessibilityScore,
            List<ExecutedCheck> checks,
            List<DetectedDefect> defects) {
    }
}
