package com.sentinelx.qa.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.Test;

class Phase4ApiAndPerfRunnerTest {

    @Test
    void probesAuthorizedEndpointsAndRejectsOutOfScopeHosts() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/ok", exchange -> {
            exchange.getRequestBody().readAllBytes();
            byte[] body = "{\"status\":\"UP\"}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        });
        server.createContext("/err", exchange -> {
            exchange.getRequestBody().readAllBytes();
            byte[] body = "{\"error\":\"boom\"}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(500, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        });
        server.setExecutor(Executors.newCachedThreadPool());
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

    @Test
    void offlineLocalEndpointReturnsFailedProbeWithoutThrowing() throws IOException {
        int closedPort;
        try (ServerSocket socket = new ServerSocket(0)) {
            closedPort = socket.getLocalPort();
        }
        String offlineUrl = "http://127.0.0.1:" + closedPort + "/api";
        RestAssuredApiRunner apiRunner = new RestAssuredApiRunner(TargetScopeGuard.localLabOnly());
        ApiProbeResult offlineRes = apiRunner.probeEndpoint(offlineUrl, "GET");
        assertFalse(offlineRes.passed());
        assertEquals(0, offlineRes.statusCode());
        assertTrue(offlineRes.failureReason() != null && !offlineRes.failureReason().isBlank());

        PerformanceProbeRunner perfRunner = new PerformanceProbeRunner(TargetScopeGuard.localLabOnly());
        PerformanceMetrics offlinePerf = perfRunner.measure(offlineUrl, 2, 2_000L);
        assertFalse(offlinePerf.passedThreshold());
    }
}
