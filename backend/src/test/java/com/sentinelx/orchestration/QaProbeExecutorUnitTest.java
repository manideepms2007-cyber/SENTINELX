package com.sentinelx.orchestration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sentinelx.orchestration.QaProbeExecutor.ProbeBatchOutcome;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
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
            byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "text/html; charset=utf-8");
            exchange.getResponseHeaders().add("X-Content-Type-Options", "nosniff");
            exchange.getResponseHeaders().add("X-Frame-Options", "DENY");
            exchange.sendResponseHeaders(200, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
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
                    2_000L,
                    true,
                    false,
                    null);

            assertEquals(8, outcome.passedCount());
            assertEquals(0, outcome.failedCount());
            assertEquals(100, outcome.accessibilityScore());
            assertTrue(outcome.defects().isEmpty());
            Path expectedPng = tempShots.resolve("ASM-UNIT001").resolve("ASM-UNIT001-ui.png");
            assertNotNull(outcome.checks().getFirst().screenshotFileName());
            assertTrue(Files.exists(expectedPng));

            ProbeBatchOutcome whiteBoxOnly = executor.executeProbes(
                    "ASM-WB001",
                    "WHITE_BOX",
                    "https://github.com/sentinelx/demo-target",
                    Set.of("DEPENDENCY_TESTING"),
                    2_000L,
                    false,
                    false,
                    null);
            assertEquals(1, whiteBoxOnly.skippedCount());
            assertFalse(whiteBoxOnly.checks().isEmpty());
        } finally {
            server.stop(0);
            try (var stream = Files.walk(tempShots)) {
                stream.sorted((a, b) -> b.compareTo(a)).forEach(p -> p.toFile().delete());
            }
        }
    }
}
