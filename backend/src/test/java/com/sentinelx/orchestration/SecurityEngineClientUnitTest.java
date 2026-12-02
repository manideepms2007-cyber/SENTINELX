package com.sentinelx.orchestration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sentinelx.common.ScopeViolationException;
import com.sentinelx.common.UpstreamServiceException;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;

class SecurityEngineClientUnitTest {

    @Test
    void propagatesCorrelationIdAndParsesWhiteBoxResponse() throws IOException {
        AtomicInteger status = new AtomicInteger(200);
        AtomicReference<String> body = new AtomicReference<>("""
                {
                  "project_key": "P5",
                  "repository_url": "https://github.com/sentinelx/demo",
                  "target_host": "github.com",
                  "profile": "SAFE",
                  "scanners_executed": ["SEMGREP"],
                  "total_findings": 0,
                  "total_dependencies": 0,
                  "scanner_results": []
                }
                """);
        AtomicReference<String> seenCorr = new AtomicReference<>();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/v1/scans/whitebox", exchange -> {
            seenCorr.set(exchange.getRequestHeaders().getFirst("X-Correlation-ID"));
            byte[] bytes = body.get().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(status.get(), bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        });
        server.start();

        try {
            SecurityEngineClient client = new SecurityEngineClient(
                    "http://127.0.0.1:" + server.getAddress().getPort(), 10, new ObjectMapper());
            MDC.put("correlationId", "corr-p5-unit");
            var res = client.executeWhiteBoxScan(
                    "https://github.com/sentinelx/demo",
                    "P5",
                    List.of("https://github.com/sentinelx/demo"),
                    List.of("SECURITY_TESTING"),
                    List.of("SEMGREP"),
                    "SAFE");
            assertEquals("P5", res.projectKey());
            assertEquals("corr-p5-unit", seenCorr.get());

            status.set(403);
            body.set("{\"detail\":\"Blocked target host\"}");
            assertThrows(ScopeViolationException.class, () -> client.executeWhiteBoxScan(
                    "http://169.254.169.254/repo", "P5", List.of(), List.of(), List.of(), "SAFE"));

            status.set(502);
            body.set("{\"detail\":\"git clone failed\"}");
            assertThrows(UpstreamServiceException.class, () -> client.executeWhiteBoxScan(
                    "https://github.com/sentinelx/missing", "P5", List.of(), List.of(), List.of(), "SAFE"));
        } finally {
            MDC.clear();
            server.stop(0);
        }
    }
}
