package com.sentinelx.qa.regression;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertTrue;

import com.sentinelx.qa.api.TargetScopeGuard;
import com.sentinelx.qa.ui.UiDriverConfig;
import com.sentinelx.qa.ui.UiJourneyStep;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.Proxy;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executors;
import org.openqa.selenium.By;
import org.openqa.selenium.WebDriver;
import org.openqa.selenium.WebElement;
import org.testng.annotations.Test;

public class CoordinatorSeleniumAndMutationTest {

    @Test
    public void coordinatesPlaywrightSeleniumOpenApiMutationAndArtifactsTogether() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            exchange.getRequestBody().readAllBytes();
            String html = """
                    <!doctype html><html lang="en"><head><title>Portal</title></head><body>
                    <main><h1>Welcome Dashboard</h1>
                    <form><input name="email" aria-label="Email" type="email"/>
                    <button type="submit">Update Profile</button></form></main></body></html>
                    """;
            byte[] out = html.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
            exchange.sendResponseHeaders(200, out.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(out);
            }
        });
        server.createContext("/openapi.json", exchange -> {
            exchange.getRequestBody().readAllBytes();
            String spec = """
                    {
                      "openapi": "3.0.1",
                      "paths": {
                        "/api/status": {
                          "get": {
                            "responses": {
                              "200": {
                                "description": "ok",
                                "content": {
                                  "application/json": {
                                    "schema": {
                                      "type": "object",
                                      "required": ["ok"],
                                      "properties": { "ok": { "type": "boolean" } }
                                    }
                                  }
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                    """;
            byte[] out = spec.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, out.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(out);
            }
        });
        server.createContext("/api/status", exchange -> {
            exchange.getRequestBody().readAllBytes();
            int code = "POST".equals(exchange.getRequestMethod()) ? 405 : 200;
            byte[] out = "{\"ok\":true}".getBytes(StandardCharsets.UTF_8);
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
            WebDriver mockDriver = createSeleniumMockDriver();

            RegressionSuiteContext ctx = new RegressionSuiteContext(
                    "multi-engine-suite",
                    new UiDriverConfig("chrome", true, baseUrl + "/", Duration.ofSeconds(3), false)
                            .withTraceAndJourney(false, true),
                    guard);
            QaAssessmentCoordinator coordinator = new QaAssessmentCoordinator(ctx, () -> mockDriver);
            Path workDir = Path.of("target", "qa-test-artifacts");
            List<UiJourneyStep> steps = List.of(
                    new UiJourneyStep("FILL", "input[name='email']", "qa@sentinelx.local", null),
                    new UiJourneyStep("ASSERT_TEXT", "h1", null, "Welcome Dashboard"));

            QaCategoryRunSpec spec = new QaCategoryRunSpec(
                    "ASM-E2E-01",
                    baseUrl + "/",
                    List.of("UI_TESTING", "API_TESTING"),
                    workDir,
                    2_000L,
                    "FULL",
                    true,
                    null).withExecutionOptions(false, true, null)
                    .withAdvancedOptions("SELENIUM", steps, "/openapi.json", true);

            QaSuiteReport report = coordinator.execute(spec);
            assertNotNull(report);
            assertTrue(report.checks().stream()
                    .anyMatch(c -> "QA-SELENIUM-01".equals(c.caseKey()) && "PASSED".equals(c.status())));
            assertTrue(report.checks().stream()
                    .anyMatch(c -> "QA-UI-JOURNEY-01".equals(c.caseKey()) && "PASSED".equals(c.status())));
            assertTrue(report.checks().stream()
                    .anyMatch(c -> "QA-API-CONTRACT-01".equals(c.caseKey()) && "PASSED".equals(c.status())));
            assertTrue(report.checks().stream()
                    .anyMatch(c -> "QA-API-MUTATION-01".equals(c.caseKey()) && "PASSED".equals(c.status())));
            assertEquals(report.failedCount(), 0);
            assertTrue(report.artifacts().stream()
                    .anyMatch(a -> "OPENAPI_MUTATION_JSON".equals(a.artifactType())));
        } finally {
            server.stop(0);
        }
    }

    private static WebDriver createSeleniumMockDriver() {
        String html = """
                <!doctype html><html lang="en"><head><title>Portal</title></head><body>
                <h1>Welcome Dashboard</h1>
                <form><input name="email" type="email"/><button type="submit">Save</button></form>
                </body></html>
                """;
        WebElement element = (WebElement) Proxy.newProxyInstance(
                WebElement.class.getClassLoader(),
                new Class<?>[] {WebElement.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getText" -> "Welcome Dashboard";
                    case "clear", "click", "submit", "sendKeys" -> null;
                    default -> null;
                });
        WebDriver.Options options = (WebDriver.Options) Proxy.newProxyInstance(
                WebDriver.Options.class.getClassLoader(),
                new Class<?>[] {WebDriver.Options.class},
                (proxy, method, args) -> {
                    if ("timeouts".equals(method.getName())) {
                        return Proxy.newProxyInstance(
                                WebDriver.Timeouts.class.getClassLoader(),
                                new Class<?>[] {WebDriver.Timeouts.class},
                                (p, m, a) -> p);
                    }
                    return null;
                });
        return (WebDriver) Proxy.newProxyInstance(
                WebDriver.class.getClassLoader(),
                new Class<?>[] {WebDriver.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "manage" -> options;
                    case "get", "quit" -> null;
                    case "getTitle" -> "Portal";
                    case "getPageSource" -> html;
                    case "findElement" -> element;
                    case "findElements" -> {
                        By by = (By) args[0];
                        if (by.toString().contains("email") || by.toString().contains("a, button")) {
                            yield List.of(element);
                        }
                        yield List.of();
                    }
                    default -> null;
                });
    }
}
