package com.sentinelx.qa.ui;

import org.openqa.selenium.By;
import org.openqa.selenium.OutputType;
import org.openqa.selenium.TakesScreenshot;
import org.openqa.selenium.WebDriver;
import org.openqa.selenium.WebDriverException;
import org.openqa.selenium.WebElement;
import org.openqa.selenium.chrome.ChromeDriver;
import org.openqa.selenium.edge.EdgeDriver;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Selenium WebDriver runner supporting Chrome/Edge compatibility execution and multi-step UI journeys.
 */
public class SeleniumWebDriverRunner {

    private final UiDriverConfig config;
    private final Path screenshotDir;
    private final Consumer<String> scopeValidator;
    private final Supplier<WebDriver> driverSupplier;

    public SeleniumWebDriverRunner(UiDriverConfig config, Path screenshotDir, Consumer<String> scopeValidator) {
        this(config, screenshotDir, scopeValidator, null);
    }

    public SeleniumWebDriverRunner(
            UiDriverConfig config,
            Path screenshotDir,
            Consumer<String> scopeValidator,
            Supplier<WebDriver> driverSupplier) {
        this.config = Objects.requireNonNull(config, "UiDriverConfig must not be null");
        this.screenshotDir = screenshotDir;
        this.scopeValidator = Objects.requireNonNull(scopeValidator, "scopeValidator must not be null");
        this.driverSupplier = driverSupplier != null ? driverSupplier : () -> createDefaultDriver(this.config);
    }

    public UiProbeResult probe(String targetUrl) {
        return probeJourney(targetUrl, List.of());
    }

    public UiProbeResult probeJourney(String targetUrl, List<UiJourneyStep> steps) {
        scopeValidator.accept(targetUrl);
        long start = System.nanoTime();
        String browser = config.browser() == null ? "chrome" : config.browser().trim().toLowerCase(Locale.ROOT);
        String engineLabel = "SELENIUM_" + (browser.contains("edge") ? "EDGE" : "CHROME");

        WebDriver driver = null;
        try {
            driver = driverSupplier.get();
            driver.manage().timeouts().implicitlyWait(config.defaultTimeout());
            driver.manage().timeouts().pageLoadTimeout(config.defaultTimeout());
            driver.get(targetUrl);

            String stepFailure = executeSteps(driver, steps);
            String title = driver.getTitle() == null ? "" : driver.getTitle();
            String html = driver.getPageSource() == null ? "" : driver.getPageSource();
            int interactiveCount = driver.findElements(
                    By.cssSelector("a, button, input, form, select, textarea")).size();
            AccessibilityAuditResult audit = AccessibilityAnalyzer.analyze(html, title);
            String savedScreenshot = captureScreenshot(driver);

            long durationMs = (System.nanoTime() - start) / 1_000_000L;
            boolean passed = stepFailure == null;
            return new UiProbeResult(
                    targetUrl,
                    engineLabel,
                    title,
                    200,
                    durationMs,
                    passed,
                    interactiveCount,
                    0,
                    savedScreenshot,
                    audit,
                    List.of(),
                    stepFailure,
                    null);
        } catch (WebDriverException | IllegalStateException ex) {
            long durationMs = (System.nanoTime() - start) / 1_000_000L;
            String message = summarizeException(ex);
            return new UiProbeResult(
                    targetUrl,
                    engineLabel,
                    "",
                    0,
                    durationMs,
                    false,
                    0,
                    0,
                    null,
                    null,
                    List.of(),
                    "Selenium WebDriver unavailable or failed: " + message,
                    null);
        } finally {
            if (driver != null) {
                try {
                    driver.quit();
                } catch (RuntimeException ignored) {
                    // Best-effort driver shutdown.
                }
            }
        }
    }

    private String executeSteps(WebDriver driver, List<UiJourneyStep> steps) {
        if (steps == null || steps.isEmpty()) {
            return null;
        }
        for (UiJourneyStep step : steps) {
            if (step == null || step.action() == null) {
                continue;
            }
            String action = step.action().trim().toUpperCase(Locale.ROOT);
            switch (action) {
                case "NAVIGATE" -> {
                    scopeValidator.accept(step.value());
                    driver.get(step.value());
                }
                case "FILL" -> {
                    WebElement input = driver.findElement(By.cssSelector(step.selector()));
                    input.clear();
                    input.sendKeys(step.value() == null ? "" : step.value());
                }
                case "CLICK" -> driver.findElement(By.cssSelector(step.selector())).click();
                case "SUBMIT" -> driver.findElement(By.cssSelector(step.selector())).submit();
                case "ASSERT_TEXT" -> {
                    String css = (step.selector() == null || step.selector().isBlank()) ? "body" : step.selector();
                    String observed = driver.findElement(By.cssSelector(css)).getText();
                    String expected = step.expectedText() == null ? "" : step.expectedText();
                    if (observed == null || !observed.contains(expected)) {
                        return "Journey assertion failed: expected '" + expected + "' inside " + css;
                    }
                }
                default -> {
                    return "Unsupported Selenium journey step action: " + action;
                }
            }
        }
        return null;
    }

    private String captureScreenshot(WebDriver driver) {
        if (!config.enableBrowserCapture() || screenshotDir == null || !(driver instanceof TakesScreenshot shotDriver)) {
            return null;
        }
        try {
            Files.createDirectories(screenshotDir);
            byte[] png = shotDriver.getScreenshotAs(OutputType.BYTES);
            Path out = screenshotDir.resolve("selenium-ui-" + UUID.randomUUID().toString().substring(0, 8) + ".png");
            Files.write(out, png);
            return out.toAbsolutePath().toString();
        } catch (IOException | WebDriverException ex) {
            return null;
        }
    }

    private static WebDriver createDefaultDriver(UiDriverConfig cfg) {
        String browser = cfg.browser() == null ? "chrome" : cfg.browser().trim().toLowerCase(Locale.ROOT);
        if (browser.contains("edge")) {
            return new EdgeDriver(SeleniumCompatibilityOptions.buildEdgeOptions(cfg));
        }
        return new ChromeDriver(SeleniumCompatibilityOptions.buildChromeOptions(cfg));
    }

    private static String summarizeException(RuntimeException ex) {
        String raw = ex.getMessage();
        if (raw == null || raw.isBlank()) {
            return ex.getClass().getSimpleName();
        }
        int nl = raw.indexOf('\n');
        String singleLine = nl > 0 ? raw.substring(0, nl) : raw;
        return singleLine.length() > 180 ? singleLine.substring(0, 180) : singleLine;
    }
}
