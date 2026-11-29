package com.sentinelx.qa.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class Phase4ApiAndPerfRunnerTest {

    @Test
    void probesAuthorizedEndpointsAndRejectsOutOfScopeHosts() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/ok", exchange -> {
            byte[] body = "{\"status\":\"UP\"}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.createContext("/err", exchange -> {
            byte[] body = "{\"error\":\"boom\"}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(500, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        try {
            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            RestAssuredApiRunner apiRunner = new RestAssuredApiRunner(TargetScopeGuard.localLabOnly());

            ApiProbeResult okRes = apiRunner.probeEndpoint(baseUrl + "/ok", "GET");
            assertTrue(okRes.passed());
            assertEquals(200, okRes.statusCode());
            assertTrue(okRes.responseBytes() > 0);

            ApiProbeResult errRes = apiRunner.probeEndpoint(baseUrl + "/err", "GET");
            assertFalse(errRes.passed());
            assertEquals(500, errRes.statusCode());

            assertThrows(SecurityException.class,
                    () -> apiRunner.probeEndpoint("https://example.com/api", "GET"));

            PerformanceProbeRunner perfRunner = new PerformanceProbeRunner(TargetScopeGuard.localLabOnly());
            PerformanceMetrics metrics = perfRunner.measure(baseUrl + "/ok", 3, 2_000L);
            assertEquals(3, metrics.sampleCount());
            assertTrue(metrics.passedThreshold());
            assertTrue(metrics.p95Ms() >= 1L);
        } finally {
            server.stop(0);
        }
    }
}
