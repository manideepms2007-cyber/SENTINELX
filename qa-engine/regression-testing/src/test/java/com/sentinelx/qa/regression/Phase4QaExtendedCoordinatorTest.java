package com.sentinelx.qa.regression;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertTrue;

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
import java.util.concurrent.Executors;
import org.testng.annotations.Test;

public class Phase4QaExtendedCoordinatorTest {

    @Test
    public void whiteBoxModeAndDependencyCategoryAreExplicitlySkipped() throws IOException {
        Path tempDir = Files.createTempDirectory("sentinelx-qa-skip-");
        HttpServer server = startServer("text/plain; charset=utf-8", "ok", false);
        try {
            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            QaAssessmentCoordinator coordinator = buildCoordinator(baseUrl);
            QaSuiteReport whiteBoxReport = coordinator.execute(new QaCategoryRunSpec(
                    "ASM-WB01",
                    baseUrl,
                    List.of("FUNCTIONAL_QA"),
                    tempDir,
                    2000L,
                    "WHITE_BOX",
                    false,
                    null));
            assertEquals(whiteBoxReport.failedCount(), 0);
            assertEquals(whiteBoxReport.skippedCount(), 1);
            assertTrue(whiteBoxReport.checks().stream()
                    .anyMatch(c -> "QA-SCOPE-INFO".equals(c.caseKey()) && "SKIPPED".equals(c.status())));

            QaSuiteReport depReport = coordinator.execute(new QaCategoryRunSpec(
                    "ASM-SCA01",
                    baseUrl,
                    List.of("DEPENDENCY_TESTING"),
                    tempDir,
                    2000L,
                    "FULL",
                    false,
                    null));
            assertEquals(depReport.failedCount(), 0);
            assertEquals(depReport.skippedCount(), 1);
            assertTrue(depReport.checks().stream()
                    .anyMatch(c -> "QA-SCA-INFO".equals(c.caseKey()) && "SKIPPED".equals(c.status())));
        } finally {
            server.stop(0);
            deleteTree(tempDir);
        }
    }

    @Test
    public void apiTestingFlagsMalformedJsonPayload() throws IOException {
        Path tempDir = Files.createTempDirectory("sentinelx-qa-json-");
        HttpServer server = startServer("application/json; charset=utf-8", "{broken-json", false);
        try {
            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            QaAssessmentCoordinator coordinator = buildCoordinator(baseUrl);
            QaSuiteReport report = coordinator.execute(new QaCategoryRunSpec(
                    "ASM-JSON01",
                    baseUrl,
                    List.of("API_TESTING"),
                    tempDir,
                    2000L,
                    "FULL",
                    false,
                    null));

            assertEquals(report.failedCount(), 1);
            assertTrue(report.checks().stream()
                    .anyMatch(c -> "QA-API-01".equals(c.caseKey()) && "FAILED".equals(c.status())));
            assertFalse(report.defects().isEmpty());
        } finally {
            server.stop(0);
            deleteTree(tempDir);
        }
    }

    @Test
    public void configurationTestingValidatesSecurityHeaders() throws IOException {
        Path tempDir = Files.createTempDirectory("sentinelx-qa-cfg-");
        HttpServer hardened = startServer("text/html; charset=utf-8", "<html><title>Hardened</title></html>", true);
        HttpServer unhardened = startServer("text/html; charset=utf-8", "<html><title>Plain</title></html>", false);
        try {
            String hardenedUrl = "http://127.0.0.1:" + hardened.getAddress().getPort();
            QaSuiteReport passReport = buildCoordinator(hardenedUrl).execute(new QaCategoryRunSpec(
                    "ASM-CFG01",
                    hardenedUrl,
                    List.of("CONFIGURATION_TESTING"),
                    tempDir,
                    2000L,
                    "FULL",
                    false,
                    null));
            assertEquals(passReport.passedCount(), 1);
            assertEquals(passReport.failedCount(), 0);
            assertTrue(passReport.checks().stream()
                    .anyMatch(c -> "QA-CFG-01".equals(c.caseKey()) && "PASSED".equals(c.status())));

            String plainUrl = "http://127.0.0.1:" + unhardened.getAddress().getPort();
            QaSuiteReport failReport = buildCoordinator(plainUrl).execute(new QaCategoryRunSpec(
                    "ASM-CFG02",
                    plainUrl,
                    List.of("CONFIGURATION_TESTING"),
                    tempDir,
                    2000L,
                    "FULL",
                    false,
                    null));
            assertEquals(failReport.failedCount(), 1);
            assertTrue(failReport.checks().stream()
                    .anyMatch(c -> "QA-CFG-01".equals(c.caseKey()) && "FAILED".equals(c.status())));
            assertFalse(failReport.defects().isEmpty());
        } finally {
            hardened.stop(0);
            unhardened.stop(0);
            deleteTree(tempDir);
        }
    }

    private static QaAssessmentCoordinator buildCoordinator(String targetUrl) {
        UiDriverConfig uiConfig = new UiDriverConfig("chrome", true, targetUrl, Duration.ofSeconds(5), false);
        RegressionSuiteContext context = new RegressionSuiteContext(
                "REGRESSION_GATE",
                uiConfig,
                TargetScopeGuard.localLabOnly());
        return new QaAssessmentCoordinator(context);
    }

    private static HttpServer startServer(String contentType, String body, boolean withSecurityHeaders)
            throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", contentType);
            if (withSecurityHeaders) {
                exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
                exchange.getResponseHeaders().set("X-Frame-Options", "DENY");
                exchange.getResponseHeaders().set("Content-Security-Policy", "default-src 'self'");
                exchange.getResponseHeaders().set("Referrer-Policy", "no-referrer");
            }
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        });
        server.setExecutor(Executors.newSingleThreadExecutor());
        server.start();
        return server;
    }

    private static void deleteTree(Path dir) {
        try (var walk = Files.walk(dir)) {
            walk.sorted((a, b) -> b.compareTo(a)).forEach(p -> p.toFile().delete());
        } catch (IOException ignored) {
            // Best-effort cleanup of temporary test directory.
        }
    }
}
