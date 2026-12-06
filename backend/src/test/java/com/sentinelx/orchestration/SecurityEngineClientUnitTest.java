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
        AtomicReference<String> seenToken = new AtomicReference<>();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/v1/scans/whitebox", exchange -> {
            seenCorr.set(exchange.getRequestHeaders().getFirst("X-Correlation-ID"));
            seenToken.set(exchange.getRequestHeaders().getFirst("X-SentinelX-Worker-Token"));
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
                    "http://127.0.0.1:" + server.getAddress().getPort(),
                    10,
                    "unit-worker-secret",
                    "",
                    new ObjectMapper());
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
            assertEquals("unit-worker-secret", seenToken.get());

            status.set(401);
            body.set("{\"detail\":\"Unauthorized worker caller\"}");
            assertThrows(UpstreamServiceException.class, () -> client.executeWhiteBoxScan(
                    "https://github.com/sentinelx/demo", "P5", List.of(), List.of(), List.of(), "SAFE"));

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

    @Test
    void propagatesCorrelationIdAndParsesBlackBoxDastResponse() throws IOException {
        AtomicInteger status = new AtomicInteger(200);
        AtomicReference<String> body = new AtomicReference<>("""
                {
                  "project_key": "P6",
                  "target_url": "http://localhost:3001",
                  "target_host": "localhost",
                  "profile": "SAFE",
                  "scanners_executed": ["OWASP_ZAP", "API_SECURITY"],
                  "total_findings": 1,
                  "scanner_results": [
                    {
                      "scanner": "API_SECURITY",
                      "scan_type": "API_SECURITY",
                      "mode": "BUILTIN_API_SECURITY",
                      "exit_code": 0,
                      "duration_ms": 14,
                      "files_scanned": 3,
                      "payload_sha256": "%s",
                      "raw_payload": {"mode": "BUILTIN_API_SECURITY", "findings_count": 1},
                      "dependencies": [],
                      "findings": [
                        {
                          "scanner": "API_SECURITY",
                          "scan_type": "API_SECURITY",
                          "rule_id": "api.bola.unauthenticated-object-access",
                          "title": "BOLA / IDOR object exposure",
                          "description": "Unauthenticated GET leaked email",
                          "severity": "HIGH",
                          "cvss_score": 7.8,
                          "cwe_id": "CWE-639",
                          "owasp_category": "API1:2023-Broken Object Level Authorization",
                          "endpoint_url": "http://localhost:3001/api/users/1",
                          "http_method": "GET",
                          "evidence": "HTTP 200 JSON email field exposed",
                          "remediation": "Require object ownership check",
                          "fingerprint": "api_security:test-001"
                        }
                      ]
                    }
                  ]
                }
                """.formatted("d".repeat(64)));
        AtomicReference<String> seenCorr = new AtomicReference<>();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/v1/scans/blackbox", exchange -> {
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
                    "http://127.0.0.1:" + server.getAddress().getPort(),
                    10,
                    "unit-worker-secret",
                    "",
                    new ObjectMapper());
            MDC.put("correlationId", "corr-p6-unit");
            var res = client.executeBlackBoxScan(
                    "http://localhost:3001",
                    "P6",
                    List.of("http://localhost:3001"),
                    List.of("SECURITY_TESTING", "API_TESTING"),
                    List.of("OWASP_ZAP", "API_SECURITY"),
                    "SAFE",
                    List.of("http://localhost:3001/api/users/1"));
            assertEquals("P6", res.projectKey());
            assertEquals("corr-p6-unit", seenCorr.get());
            var finding = res.scannerResults().get(0).findings().get(0);
            assertEquals("http://localhost:3001/api/users/1", finding.endpointUrl());
            assertEquals("GET", finding.httpMethod());

            status.set(403);
            body.set("{\"detail\":\"Blocked DAST target\"}");
            assertThrows(ScopeViolationException.class, () -> client.executeBlackBoxScan(
                    "http://169.254.169.254/", "P6", List.of(), List.of(), List.of(), "SAFE", List.of()));
        } finally {
            MDC.clear();
            server.stop(0);
        }
    }
}
