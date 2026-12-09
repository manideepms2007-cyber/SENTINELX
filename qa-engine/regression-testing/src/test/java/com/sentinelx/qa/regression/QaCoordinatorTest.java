package com.sentinelx.qa.regression;

import com.sentinelx.qa.api.TargetScopeGuard;
import com.sentinelx.qa.ui.UiDriverConfig;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executors;
import org.testng.Assert;
import org.testng.annotations.Test;

public class QaCoordinatorTest {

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
            exchange.getRequestBody().readAllBytes();
            byte[] bytes = flawedHtml.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "text/html; charset=utf-8");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        });
        server.createContext("/hero.png", exchange -> {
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
        Path tempDir = Files.createTempDirectory("sentinelx-qa-reg");
        try {
            String targetUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/app";
            RegressionSuiteContext context = new RegressionSuiteContext(
                    "qa-test-suite",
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
            Assert.assertEquals(report.checks().size(), 6, "checks=" + report.checks());
            Assert.assertTrue(report.failedCount() >= 2, "checks=" + report.checks());
            QaExecutedCheck uiCheck = report.checks().stream()
                    .filter(c -> "QA-UI-01".equals(c.caseKey()))
                    .findFirst()
                    .orElseThrow();
            if ("PLAYWRIGHT_UNAVAILABLE".equals(uiCheck.clientName())) {
                Assert.assertEquals(uiCheck.status(), "FAILED");
                Assert.assertFalse(Files.exists(tempDir.resolve("ASM-TEST-100-ui.png")));
            } else {
                Assert.assertTrue(
                        report.passedCount() >= 3,
                        "Expected >=3 passed checks, got passed=" + report.passedCount()
                                + ", failed=" + report.failedCount()
                                + ", checks=" + report.checks());
                Assert.assertFalse(report.defects().isEmpty());
                Assert.assertTrue(Files.exists(tempDir.resolve("ASM-TEST-100-ui.png")));
            }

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
