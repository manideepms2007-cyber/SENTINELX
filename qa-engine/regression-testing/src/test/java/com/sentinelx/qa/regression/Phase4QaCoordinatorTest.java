package com.sentinelx.qa.regression;

import com.sentinelx.qa.api.TargetScopeGuard;
import com.sentinelx.qa.ui.UiDriverConfig;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import org.testng.Assert;
import org.testng.annotations.Test;

public class Phase4QaCoordinatorTest {

    @Test
    public void coordinatesFullQaRunAndCreatesDefectsForAccessibilityGaps() throws IOException {
        String flawedHtml = """
                <html>
                <head><title></title></head>
                <body><img src="/hero.png" /><input type="text" /></body>
                </html>
                """;
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/app", exchange -> {
            byte[] bytes = flawedHtml.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "text/html; charset=utf-8");
            exchange.sendResponseHeaders(200, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.createContext("/hero.png", exchange -> {
            byte[] emptyGif = new byte[] {71, 73, 70, 56, 57, 97, 1, 0, 1, 0};
            exchange.getResponseHeaders().add("Content-Type", "image/gif");
            exchange.sendResponseHeaders(200, emptyGif.length);
            exchange.getResponseBody().write(emptyGif);
            exchange.close();
        });
        server.start();
        Path tempDir = Files.createTempDirectory("sentinelx-qa-reg");
        try {
            String targetUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/app";
            RegressionSuiteContext context = new RegressionSuiteContext(
                    "phase4-test-suite",
                    new UiDriverConfig("chrome", true, targetUrl, Duration.ofSeconds(5)),
                    new TargetScopeGuard(Set.of("127.0.0.1")));
            QaAssessmentCoordinator coordinator = new QaAssessmentCoordinator(context);

            QaSuiteReport report = coordinator.execute(new QaCategoryRunSpec(
                    "ASM-TEST-100",
                    targetUrl,
                    List.of(
                            "FUNCTIONAL_QA",
                            "UI_TESTING",
                            "API_TESTING",
                            "PERFORMANCE_TESTING",
                            "ACCESSIBILITY_TESTING",
                            "COMPATIBILITY_TESTING",
                            "REGRESSION_TESTING"),
                    tempDir,
                    2_000L));

            Assert.assertEquals(report.assessmentKey(), "ASM-TEST-100");
            Assert.assertEquals(report.checks().size(), 6);
            Assert.assertTrue(report.passedCount() >= 3);
            Assert.assertTrue(report.failedCount() >= 2);
            Assert.assertFalse(report.defects().isEmpty());
            Assert.assertTrue(Files.exists(tempDir.resolve("ASM-TEST-100-ui.png")));

            Assert.expectThrows(SecurityException.class, () -> coordinator.execute(new QaCategoryRunSpec(
                    "ASM-BLOCKED",
                    "http://169.254.169.254/latest/meta-data",
                    List.of("API_TESTING"),
                    tempDir,
                    2_000L)));
        } finally {
            server.stop(0);
            Files.walk(tempDir)
                    .sorted((a, b) -> b.compareTo(a))
                    .forEach(p -> p.toFile().delete());
        }
    }
}
