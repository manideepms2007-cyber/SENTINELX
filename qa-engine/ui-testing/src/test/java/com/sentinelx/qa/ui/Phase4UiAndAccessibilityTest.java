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

public class Phase4UiAndAccessibilityTest {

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
            PlaywrightUiRunner runner = new PlaywrightUiRunner(
                    UiDriverConfig.defaultLocalConfig(),
                    url -> {
                        if (!url.startsWith("http://127.0.0.1:") && !url.startsWith("http://localhost:")) {
                            throw new SecurityException("Blocked out-of-scope UI target: " + url);
                        }
                    });
            UiProbeResult result = runner.inspect("http://127.0.0.1:" + server.getAddress().getPort() + "/", shotFile);
            Assert.assertTrue(result.passed());
            Assert.assertEquals(result.httpStatus(), 200);
            Assert.assertEquals(result.pageTitle(), "SentinelX Sample App");
            Assert.assertTrue(result.interactiveElementCount() >= 2);
            Assert.assertNotNull(result.screenshotPath());
            Assert.assertTrue(Files.exists(shotFile));

            Assert.expectThrows(SecurityException.class,
                    () -> runner.inspect("https://example.com/", shotFile));
        } finally {
            server.stop(0);
            Files.walk(tempDir)
                    .sorted((a, b) -> b.compareTo(a))
                    .forEach(p -> p.toFile().delete());
        }
    }
}
