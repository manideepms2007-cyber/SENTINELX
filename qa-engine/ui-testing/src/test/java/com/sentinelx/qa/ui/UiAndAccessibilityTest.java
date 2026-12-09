package com.sentinelx.qa.ui;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.Executors;
import org.openqa.selenium.chrome.ChromeOptions;
import org.openqa.selenium.edge.EdgeOptions;
import org.testng.Assert;
import org.testng.annotations.Test;

public class UiAndAccessibilityTest {

    @Test
    public void auditsAccessibilityAndCapturesScreenshotForAuthorizedTarget() throws IOException {
        String accessibleHtml = """
                <!doctype html>
                <html lang="en">
                <head>
                  <meta charset="utf-8" />
                  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
                  <title>SentinelX Sample App</title>
                </head>
                <body>
                  <h1>Welcome</h1>
                  <img src="/logo.png" alt="Logo" />
                  <label for="email">Email</label>
                  <input id="email" type="email" />
                  <button type="button">Submit</button>
                </body>
                </html>
                """;
        AccessibilityAuditResult cleanAudit = AccessibilityAnalyzer.analyze(accessibleHtml, null);
        Assert.assertEquals(cleanAudit.score(), 100);
        Assert.assertTrue(cleanAudit.accessibilityFindings().isEmpty());
        Assert.assertTrue(cleanAudit.compatibilityFindings().isEmpty());

        AccessibilityAuditResult poorAudit = AccessibilityAnalyzer.analyze(
                "<html><body><img src='a.png'><input type='text'></body></html>", null);
        Assert.assertTrue(poorAudit.score() < 60);
        Assert.assertFalse(poorAudit.accessibilityFindings().isEmpty());
        Assert.assertFalse(poorAudit.compatibilityFindings().isEmpty());

        ChromeOptions chromeOpts = SeleniumCompatibilityOptions.buildChromeOptions(UiDriverConfig.defaultLocalConfig());
        EdgeOptions edgeOpts = SeleniumCompatibilityOptions.buildEdgeOptions(UiDriverConfig.defaultLocalConfig());
        Assert.assertNotNull(chromeOpts);
        Assert.assertNotNull(edgeOpts);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            exchange.getRequestBody().readAllBytes();
            byte[] bytes = accessibleHtml.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "text/html; charset=utf-8");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        });
        server.createContext("/logo.png", exchange -> {
            exchange.getRequestBody().readAllBytes();
            byte[] emptyGif = new byte[] {71, 73, 70, 56, 57, 97, 1, 0, 1, 0};
            exchange.getResponseHeaders().add("Content-Type", "image/gif");
            exchange.sendResponseHeaders(200, emptyGif.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(emptyGif);
            }
        });
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();
        Path tempDir = Files.createTempDirectory("sentinelx-qa-ui");
        try {
            Path shotFile = tempDir.resolve("ui-check.png");
            String targetUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/";

            // 1. Explicit HTTP-only mode never synthesizes fake PNG screenshots or fake journey passes.
            UiDriverConfig httpOnlyCfg = new UiDriverConfig(
                    "chrome", true, targetUrl, java.time.Duration.ofSeconds(5), false);
            PlaywrightUiRunner httpOnlyRunner = new PlaywrightUiRunner(
                    httpOnlyCfg,
                    url -> {
                        if (!url.startsWith("http://127.0.0.1:") && !url.startsWith("http://localhost:")) {
                            throw new SecurityException("Blocked out-of-scope UI target: " + url);
                        }
                    });
            UiProbeResult httpResult = httpOnlyRunner.inspect(targetUrl, shotFile);
            Assert.assertTrue(httpResult.passed(), httpResult.failureReason());
            Assert.assertEquals(httpResult.browserEngine(), "HTTP_HTML_ONLY");
            Assert.assertEquals(httpResult.httpStatus(), 200);
            Assert.assertEquals(httpResult.pageTitle(), "SentinelX Sample App");
            Assert.assertTrue(httpResult.interactiveElementCount() >= 2);
            Assert.assertNull(httpResult.screenshotPath());
            Assert.assertFalse(Files.exists(shotFile));

            UiProbeResult unexecutedJourney = httpOnlyRunner.inspectJourney(
                    targetUrl,
                    shotFile,
                    null,
                    java.util.List.of(new UiJourneyStep("ASSERT_TEXT", "h1", null, "Welcome")));
            Assert.assertFalse(unexecutedJourney.passed());
            Assert.assertTrue(unexecutedJourney.failureReason().contains("Browser capture disabled"));
            Assert.assertFalse(Files.exists(shotFile));

            // 2. Live browser capture mode either captures an authentic Playwright PNG or reports unavailability.
            PlaywrightUiRunner browserRunner = new PlaywrightUiRunner(
                    UiDriverConfig.defaultLocalConfig(),
                    url -> {
                        if (!url.startsWith("http://127.0.0.1:") && !url.startsWith("http://localhost:")) {
                            throw new SecurityException("Blocked out-of-scope UI target: " + url);
                        }
                    });
            UiProbeResult browserResult = browserRunner.inspect(targetUrl, shotFile);
            if ("PLAYWRIGHT_UNAVAILABLE".equals(browserResult.browserEngine())) {
                Assert.assertFalse(browserResult.passed());
                Assert.assertNull(browserResult.screenshotPath());
                Assert.assertFalse(Files.exists(shotFile));
            } else {
                Assert.assertTrue(browserResult.passed(), browserResult.failureReason());
                Assert.assertEquals(browserResult.httpStatus(), 200);
                Assert.assertNotNull(browserResult.screenshotPath());
                Assert.assertTrue(Files.exists(shotFile));
                Assert.assertTrue(Files.size(shotFile) > 100);
            }

            Assert.expectThrows(SecurityException.class,
                    () -> browserRunner.inspect("https://example.com/", shotFile));
        } finally {
            server.stop(0);
            Files.walk(tempDir)
                    .sorted((a, b) -> b.compareTo(a))
                    .forEach(p -> p.toFile().delete());
        }
    }
}
