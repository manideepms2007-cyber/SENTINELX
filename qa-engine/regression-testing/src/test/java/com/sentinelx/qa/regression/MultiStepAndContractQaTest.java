package com.sentinelx.qa.regression;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertTrue;

import com.sentinelx.qa.api.ApiProbeResult;
import com.sentinelx.qa.api.ApiSchemaSpec;
import com.sentinelx.qa.api.RestAssuredApiRunner;
import com.sentinelx.qa.api.TargetScopeGuard;
import com.sentinelx.qa.ui.PlaywrightUiRunner;
import com.sentinelx.qa.ui.SeleniumWebDriverRunner;
import com.sentinelx.qa.ui.UiDriverConfig;
import com.sentinelx.qa.ui.UiJourneyStep;
import com.sentinelx.qa.ui.UiProbeResult;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.Proxy;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import org.openqa.selenium.TakesScreenshot;
import org.openqa.selenium.WebDriver;
import org.openqa.selenium.WebElement;
import org.testng.Assert;
import org.testng.annotations.Test;

public class MultiStepAndContractQaTest {

    @Test
    public void restAssuredMutatingMethodsAndContractSchemaValidationWork() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/items", exchange -> {
            byte[] req = exchange.getRequestBody().readAllBytes();
            String method = exchange.getRequestMethod();
            String json;
            int code;
            if ("POST".equals(method)) {
                code = 201;
                json = "{\"id\":42,\"status\":\"CREATED\",\"name\":\"Widget\",\"raw\":" + req.length + "}";
            } else if ("PUT".equals(method)) {
                code = 200;
                json = "{\"id\":42,\"status\":\"UPDATED\",\"count\":\"not-an-int\"}";
            } else {
                code = 200;
                json = "{\"items\":[{\"id\":1}]}";
            }
            byte[] out = json.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(code, out.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(out);
            }
        });
        server.createContext("/openapi.json", exchange -> {
            exchange.getRequestBody().readAllBytes();
            String spec = """
                    {"openapi":"3.0.1","paths":{"/api/items":{"get":{"summary":"List"}}}}
                    """;
            byte[] out = spec.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, out.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(out);
            }
        });
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();
        try {
            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            RestAssuredApiRunner runner = new RestAssuredApiRunner(new TargetScopeGuard(Set.of("127.0.0.1")));

            ApiSchemaSpec postSchema = new ApiSchemaSpec(
                    201,
                    201,
                    List.of("id", "status", "name"),
                    Map.of("id", "integer", "name", "string"),
                    Map.of("status", List.of("CREATED", "ACTIVE")));
            ApiProbeResult postOk = runner.probeWithContract(
                    baseUrl + "/api/items",
                    "POST",
                    "{\"name\":\"Widget\"}",
                    Map.of("X-Test-Header", "contract-check"),
                    postSchema);
            assertTrue(postOk.passed(), "Expected POST contract pass: " + postOk.failureReason());
            assertEquals(postOk.statusCode(), 201);

            ApiSchemaSpec putTypeMismatch = new ApiSchemaSpec(
                    200,
                    200,
                    List.of("id", "count"),
                    Map.of("count", "integer"),
                    Map.of());
            ApiProbeResult putFail = runner.probeWithContract(
                    baseUrl + "/api/items",
                    "PUT",
                    "{\"name\":\"Widget\"}",
                    Map.of(),
                    putTypeMismatch);
            assertFalse(putFail.passed());
            assertTrue(putFail.failureReason().contains("expected type integer"));

            ApiProbeResult openApiOk = runner.discoverAndValidateOpenApi(baseUrl);
            assertTrue(openApiOk.passed(), "Expected OpenAPI probe pass: " + openApiOk.failureReason());
            assertEquals(openApiOk.statusCode(), 200);

            Assert.expectThrows(SecurityException.class, () -> runner.probeWithContract(
                    "http://169.254.169.254/latest/meta-data", "POST", "{}", Map.of(), null));
        } finally {
            server.stop(0);
        }
    }

    @Test
    public void seleniumRunnerExecutesJourneyAndHandlesMissingDriverGracefully() throws IOException {
        Path tempDir = Files.createTempDirectory("sentinelx-selenium-p7");
        List<String> recordedActions = new ArrayList<>();

        WebElement mockElement = (WebElement) Proxy.newProxyInstance(
                WebElement.class.getClassLoader(),
                new Class<?>[] {WebElement.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "clear" -> {
                        recordedActions.add("clear");
                        yield null;
                    }
                    case "sendKeys" -> {
                        recordedActions.add("sendKeys:" + ((CharSequence[]) args[0])[0]);
                        yield null;
                    }
                    case "click" -> {
                        recordedActions.add("click");
                        yield null;
                    }
                    case "submit" -> {
                        recordedActions.add("submit");
                        yield null;
                    }
                    case "getText" -> "Welcome Portal";
                    default -> null;
                });

        WebDriver.Timeouts timeoutsProxy = (WebDriver.Timeouts) Proxy.newProxyInstance(
                WebDriver.Timeouts.class.getClassLoader(),
                new Class<?>[] {WebDriver.Timeouts.class},
                (proxy, method, args) -> proxy);

        WebDriver.Options optionsProxy = (WebDriver.Options) Proxy.newProxyInstance(
                WebDriver.Options.class.getClassLoader(),
                new Class<?>[] {WebDriver.Options.class},
                (proxy, method, args) -> "timeouts".equals(method.getName()) ? timeoutsProxy : null);

        WebDriver mockDriver = (WebDriver) Proxy.newProxyInstance(
                WebDriver.class.getClassLoader(),
                new Class<?>[] {WebDriver.class, TakesScreenshot.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "manage" -> optionsProxy;
                    case "get" -> {
                        recordedActions.add("get:" + args[0]);
                        yield null;
                    }
                    case "findElement" -> mockElement;
                    case "findElements" -> List.of(mockElement, mockElement);
                    case "getTitle" -> "Selenium Portal App";
                    case "getPageSource" -> "<!DOCTYPE html><html lang='en'><head><title>Selenium Portal App</title>"
                            + "<meta name='viewport' content='width=device-width,initial-scale=1'></head>"
                            + "<body><h1>Welcome Portal</h1></body></html>";
                    case "getScreenshotAs" -> new byte[] {(byte) 0x89, 0x50, 0x4E, 0x47};
                    case "quit" -> {
                        recordedActions.add("quit");
                        yield null;
                    }
                    default -> null;
                });

        try {
            UiDriverConfig cfg = UiDriverConfig.defaultLocalConfig();
            TargetScopeGuard guard = new TargetScopeGuard(Set.of("127.0.0.1"));
            SeleniumWebDriverRunner runner = new SeleniumWebDriverRunner(
                    cfg,
                    tempDir,
                    guard::assertAuthorized,
                    () -> mockDriver);

            UiProbeResult ok = runner.probeJourney("http://127.0.0.1:8080/login", List.of(
                    new UiJourneyStep("FILL", "#username", "alice", null),
                    new UiJourneyStep("CLICK", "#submit", null, null),
                    new UiJourneyStep("ASSERT_TEXT", "#banner", null, "Welcome Portal")));
            assertTrue(ok.passed(), "Expected Selenium step pass: " + ok.failureReason());
            assertEquals(ok.browserEngine(), "SELENIUM_CHROME");
            assertEquals(ok.interactiveElementCount(), 2);
            assertNotNull(ok.screenshotPath());
            assertTrue(Files.exists(Path.of(ok.screenshotPath())));
            assertTrue(recordedActions.contains("sendKeys:alice"));
            assertTrue(recordedActions.contains("click"));
            assertTrue(recordedActions.contains("quit"));

            SeleniumWebDriverRunner failingDriverRunner = new SeleniumWebDriverRunner(
                    cfg,
                    tempDir,
                    guard::assertAuthorized,
                    () -> {
                        throw new IllegalStateException("chromedriver binary not on PATH");
                    });
            UiProbeResult graceful = failingDriverRunner.probe("http://127.0.0.1:8080/login");
            assertFalse(graceful.passed());
            assertTrue(graceful.failureReason().contains("Selenium WebDriver unavailable"));
        } finally {
            try (var walk = Files.walk(tempDir)) {
                walk.sorted((a, b) -> b.compareTo(a)).forEach(p -> p.toFile().delete());
            }
        }
    }

    @Test
    public void coordinatorEmitsMultiStepContractChecksTraceAndBaselineDiff() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/app", exchange -> {
            exchange.getRequestBody().readAllBytes();
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                byte[] err = "{\"error\":\"Method Not Allowed\"}".getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(405, err.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(err);
                }
                return;
            }
            String html = """
                    <!DOCTYPE html><html lang="en">
                    <head><title>Multi-Step Target</title>
                    <meta name="viewport" content="width=device-width, initial-scale=1"/></head>
                    <body><h1>Portal Home</h1><a href="/app">Reload</a></body></html>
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
            byte[] out = "{\"openapi\":\"3.0.1\",\"paths\":{\"/app\":{\"get\":{}}}}"
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, out.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(out);
            }
        });
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();
        Path tempDir = Files.createTempDirectory("sentinelx-qa-p7-coord");
        try {
            String targetUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/app";
            UiDriverConfig cfg = new UiDriverConfig("chrome", true, targetUrl, Duration.ofSeconds(6), true)
                    .withTraceAndJourney(true, true);
            RegressionSuiteContext context = new RegressionSuiteContext(
                    "multistep-suite",
                    cfg,
                    new TargetScopeGuard(Set.of("127.0.0.1")));
            QaAssessmentCoordinator coordinator = new QaAssessmentCoordinator(context);

            QaCategoryRunSpec runSpec = new QaCategoryRunSpec(
                    "ASM-P7-01",
                    targetUrl,
                    List.of("UI_TESTING", "API_TESTING", "REGRESSION_TESTING"),
                    tempDir,
                    2_000L,
                    "FULL",
                    true,
                    "ASM-BASE").withExecutionOptions(
                    true,
                    true,
                    Map.of("QA-UI-01", "FAILED", "QA-API-01", "PASSED"));

            QaSuiteReport report = coordinator.execute(runSpec);
            assertTrue(report.checks().stream().anyMatch(c -> "QA-UI-JOURNEY-01".equals(c.caseKey())));
            assertTrue(report.checks().stream().anyMatch(c -> "QA-API-CONTRACT-01".equals(c.caseKey())));
            QaExecutedCheck uiCheck = report.checks().stream()
                    .filter(c -> "QA-UI-01".equals(c.caseKey()))
                    .findFirst()
                    .orElseThrow();
            QaExecutedCheck regCheck = report.checks().stream()
                    .filter(c -> "QA-REG-01".equals(c.caseKey()))
                    .findFirst()
                    .orElseThrow();
            if ("PLAYWRIGHT_UNAVAILABLE".equals(uiCheck.clientName())) {
                assertEquals(uiCheck.status(), "FAILED");
                Assert.assertNull(uiCheck.screenshotPath());
                assertEquals(regCheck.status(), "FAILED");
            } else {
                assertEquals(report.failedCount(), 0, "checks=" + report.checks());
                assertEquals(regCheck.status(), "PASSED");
                assertTrue(regCheck.failureReason().contains("1 check(s) fixed"), regCheck.failureReason());
                assertNotNull(uiCheck.tracePath());
                assertTrue(Files.exists(Path.of(uiCheck.tracePath())));

                PlaywrightUiRunner directRunner = new PlaywrightUiRunner(cfg, s -> { });
                UiProbeResult explicitJourney = directRunner.inspectJourney(
                        targetUrl,
                        tempDir.resolve("direct-ui.png"),
                        tempDir.resolve("direct-trace.zip"),
                        List.of(
                                new UiJourneyStep("NAVIGATE", null, "/app", null),
                                new UiJourneyStep("ASSERT_TEXT", "h1", null, "Portal Home")));
                assertTrue(explicitJourney.passed(), explicitJourney.failureReason());
            }
        } finally {
            server.stop(0);
            try (var walk = Files.walk(tempDir)) {
                walk.sorted((a, b) -> b.compareTo(a)).forEach(p -> p.toFile().delete());
            }
        }
    }
}
