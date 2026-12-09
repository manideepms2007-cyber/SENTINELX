package com.sentinelx.orchestration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sentinelx.orchestration.QaProbeExecutor.ProbeBatchOutcome;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.Test;

class QaProbeExecutorUnitTest {

    @Test
    void executesHttpDomPerfAndAccessibilityProbesWithPngEvidence() throws IOException {
        String html = """
                <!doctype html>
                <html lang="en">
                <head>
                  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
                  <title>SentinelX Target</title>
                </head>
                <body>
                  <h1>Target Ready</h1>
                  <img src="/a.png" alt="Banner" />
                  <label for="q">Search</label>
                  <input id="q" type="text" />
                </body>
                </html>
                """;
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            exchange.getRequestBody().readAllBytes();
            byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "text/html; charset=utf-8");
            exchange.getResponseHeaders().add("X-Content-Type-Options", "nosniff");
            exchange.getResponseHeaders().add("X-Frame-Options", "DENY");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        });
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();
        Path tempShots = Files.createTempDirectory("sentinelx-unit-shots");
        try {
            QaProbeExecutor executor = new QaProbeExecutor(tempShots.toString());
            String targetUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/";
            ProbeBatchOutcome outcome = executor.executeProbes(
                    "ASM-UNIT001",
                    "FULL",
                    targetUrl,
                    Set.of(
                            "FUNCTIONAL_QA",
                            "UI_TESTING",
                            "ACCESSIBILITY_TESTING",
                            "COMPATIBILITY_TESTING",
                            "API_TESTING",
                            "PERFORMANCE_TESTING",
                            "CONFIGURATION_TESTING",
                            "REGRESSION_TESTING"),
                    10_000L,
                    true,
                    false,
                    null);

            assertEquals(7, outcome.passedCount(), () -> "Unexpected check results: " + outcome.checks());
            assertEquals(0, outcome.failedCount(), () -> "Unexpected defects: " + outcome.defects());
            assertEquals(100, outcome.accessibilityScore());
            assertTrue(outcome.defects().isEmpty());
            Path expectedPng = tempShots.resolve("ASM-UNIT001").resolve("ASM-UNIT001-ui.png");
            assertNull(outcome.checks().getFirst().screenshotFileName());
            assertFalse(Files.exists(expectedPng));

            ProbeBatchOutcome whiteBoxOnly = executor.executeProbes(
                    "ASM-WB001",
                    "WHITE_BOX",
                    "https://github.com/sentinelx/demo-target",
                    Set.of("DEPENDENCY_TESTING"),
                    10_000L,
                    false,
                    false,
                    null);
            assertEquals(1, whiteBoxOnly.skippedCount());
            assertNull(whiteBoxOnly.accessibilityScore());
            assertFalse(whiteBoxOnly.checks().isEmpty());
        } finally {
            server.stop(0);
            try (var stream = Files.walk(tempShots)) {
                stream.sorted((a, b) -> b.compareTo(a)).forEach(p -> p.toFile().delete());
            }
        }
    }

    @Test
    void fallsBackToAlternateLoopbackAddressAndFormatsNonNullConnectionError() throws IOException {
        Path tempShots = Files.createTempDirectory("sentinelx-unit-fallback");
        int closedPort;
        try (ServerSocket socket = new ServerSocket(0)) {
            closedPort = socket.getLocalPort();
        }
        try {
            QaProbeExecutor executor = new QaProbeExecutor(tempShots.toString());
            ProbeBatchOutcome unreachable = executor.executeProbes(
                    "ASM-CLOSED01",
                    "FULL",
                    "http://127.0.0.1:" + closedPort + "/",
                    Set.of("FUNCTIONAL_QA"),
                    10_000L,
                    false,
                    false,
                    null);
            assertEquals(1, unreachable.failedCount());
            String failure = unreachable.checks().getFirst().failureReason();
            assertNotNull(failure);
            assertFalse(failure.contains("error: null"), () -> "Unexpected null detail: " + failure);

            HttpServer ipv6Server = null;
            try {
                ipv6Server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("::1"), 0), 0);
            } catch (IOException ignored) {
                ipv6Server = null;
            }
            if (ipv6Server != null) {
                HttpServer activeV6 = ipv6Server;
                activeV6.createContext("/", exchange -> {
                    exchange.getRequestBody().readAllBytes();
                    String okHtml = "<!doctype html><html lang=\"en\"><head><title>V6</title></head>"
                            + "<body><h1>OK</h1></body></html>";
                    byte[] bytes = okHtml.getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().add("Content-Type", "text/html");
                    exchange.sendResponseHeaders(200, bytes.length);
                    try (OutputStream out = exchange.getResponseBody()) {
                        out.write(bytes);
                    }
                });
                activeV6.setExecutor(Executors.newCachedThreadPool());
                activeV6.start();
                try {
                    ProbeBatchOutcome v6Outcome = executor.executeProbes(
                            "ASM-V6001",
                            "FULL",
                            "http://localhost:" + activeV6.getAddress().getPort() + "/",
                            Set.of("FUNCTIONAL_QA"),
                            10_000L,
                            false,
                            false,
                            null);
                    assertEquals(1, v6Outcome.passedCount());
                    assertEquals(0, v6Outcome.failedCount());
                } finally {
                    activeV6.stop(0);
                }
            }
        } finally {
            try (var stream = Files.walk(tempShots)) {
                stream.sorted((a, b) -> b.compareTo(a)).forEach(p -> p.toFile().delete());
            }
        }
    }
}
