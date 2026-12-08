package com.sentinelx.qa.regression;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertTrue;

import com.sentinelx.qa.api.ApiNegativeProbeReport;
import com.sentinelx.qa.api.PerformanceMetrics;
import com.sentinelx.qa.api.PerformanceProbeRunner;
import com.sentinelx.qa.api.RestAssuredApiRunner;
import com.sentinelx.qa.api.TargetScopeGuard;
import com.sentinelx.qa.ui.UiDriverConfig;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executors;
import org.testng.annotations.Test;

public class AdvancedQaCapabilitiesTest {

    @Test
    public void negativeBoundaryProbesDetectUnhandledErrorsAndProfileEndpoints() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/safe", exchange -> {
            byte[] body = exchange.getRequestBody().readAllBytes();
            String method = exchange.getRequestMethod();
            String reqStr = new String(body, StandardCharsets.UTF_8);
            int code = ("POST".equals(method) && reqStr.contains("invalid_json")) ? 400 : 200;
            byte[] out = "{\"ok\":true}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(code, out.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(out);
            }
        });
        server.createContext("/api/buggy", exchange -> {
            exchange.getRequestBody().readAllBytes();
            int code = "POST".equals(exchange.getRequestMethod()) ? 500 : 200;
            String text = code == 500
                    ? "java.lang.NullPointerException: unhandled JSON failure at org.springframework."
                    : "{\"ok\":true}";
            byte[] out = text.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(code, out.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(out);
            }
        });
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();
        try {
            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            TargetScopeGuard guard = new TargetScopeGuard(Set.of("127.0.0.1"));
            RestAssuredApiRunner runner = new RestAssuredApiRunner(guard);

            ApiNegativeProbeReport cleanReport = runner.runNegativeAndBoundaryProbes(baseUrl, List.of("/api/safe"));
            assertTrue(cleanReport.passed(), cleanReport.summary());
            assertEquals(cleanReport.probesExecuted(), 3);
            assertEquals(cleanReport.unhandled5xxCount(), 0);

            ApiNegativeProbeReport buggyReport = runner.runNegativeAndBoundaryProbes(baseUrl, List.of("/api/buggy"));
            assertFalse(buggyReport.passed());
            assertEquals(buggyReport.unhandled5xxCount(), 1);
            assertEquals(buggyReport.exceptionDisclosureCount(), 1);

            PerformanceProbeRunner perfRunner = new PerformanceProbeRunner(guard);
            List<PerformanceMetrics> multiMetrics = perfRunner.profileEndpoints(
                    List.of(baseUrl + "/api/safe", baseUrl + "/api/buggy"),
                    2,
                    2_000L);
            assertEquals(multiMetrics.size(), 2);
            assertTrue(multiMetrics.stream().allMatch(PerformanceMetrics::passedThreshold));

            RegressionSuiteContext ctx = new RegressionSuiteContext(
                    "boundary-suite",
                    new UiDriverConfig("chrome", true, baseUrl + "/api/safe", Duration.ofSeconds(4), false)
                            .withTraceAndJourney(false, true),
                    guard);
            QaAssessmentCoordinator coordinator = new QaAssessmentCoordinator(ctx);
            QaSuiteReport report = coordinator.execute(new QaCategoryRunSpec(
                    "ASM-ADV-01",
                    baseUrl + "/api/safe",
                    List.of("API_TESTING"),
                    null,
                    2_000L,
                    "FULL",
                    false,
                    null));
            assertNotNull(report);
            assertTrue(report.checks().stream().anyMatch(c -> "QA-API-BOUNDARY-01".equals(c.caseKey())));
        } finally {
            server.stop(0);
        }
    }
}
