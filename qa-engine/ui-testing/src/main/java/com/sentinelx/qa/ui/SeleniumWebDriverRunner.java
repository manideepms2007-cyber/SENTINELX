package com.sentinelx.qa.ui;

import org.openqa.selenium.By;
import org.openqa.selenium.JavascriptExecutor;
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
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.logging.Level;
import org.openqa.selenium.logging.LogEntries;
import org.openqa.selenium.logging.LogEntry;
import org.openqa.selenium.logging.LogType;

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

            List<HealedLocatorEvent> healedLocators = new ArrayList<>();
            List<String> stepOutcomes = new ArrayList<>();
            List<String> consoleErrors = new ArrayList<>();
            stepOutcomes.add("SELENIUM_NAVIGATE " + targetUrl);
            String stepFailure = executeSteps(driver, targetUrl, steps, healedLocators, stepOutcomes);
            collectBrowserErrors(driver, consoleErrors);
            String title = driver.getTitle() == null ? "" : driver.getTitle();
            String html = driver.getPageSource() == null ? "" : driver.getPageSource();
            int observedHttpStatus = readObservedHttpStatus(driver);
            int interactiveCount = driver.findElements(
                    By.cssSelector("a, button, input, form, select, textarea")).size();
            AccessibilityAuditResult audit = AccessibilityAnalyzer.analyzeIfLoaded(html, title, List.of());
            String domDigest = SelfHealingLocatorSupport.computeDomDigest(html);
            String ariaSummary = SelfHealingLocatorSupport.buildAriaSummary(html, title);
            String savedScreenshot = captureScreenshot(driver);

            long durationMs = (System.nanoTime() - start) / 1_000_000L;
            String effectiveFailure = stepFailure != null
                    ? stepFailure
                    : (observedHttpStatus >= 400
                            ? "Selenium navigation returned HTTP " + observedHttpStatus
                            : (consoleErrors.isEmpty()
                                    ? null
                                    : "Selenium browser JS error: " + consoleErrors.getFirst()));
            boolean passed = effectiveFailure == null;
            String failureCategory = UiFailureCategory.classify(
                    passed, observedHttpStatus, consoleErrors, effectiveFailure, healedLocators);
            return new UiProbeResult(
                    targetUrl,
                    engineLabel,
                    title,
                    observedHttpStatus,
                    durationMs,
                    passed,
                    interactiveCount,
                    consoleErrors.size(),
                    savedScreenshot,
                    audit,
                    List.copyOf(consoleErrors),
                    effectiveFailure,
                    null,
                    failureCategory,
                    List.copyOf(healedLocators),
                    domDigest,
                    ariaSummary,
                    List.of(),
                    null,
                    List.copyOf(stepOutcomes),
                    null);
        } catch (WebDriverException | IllegalStateException ex) {
            long durationMs = (System.nanoTime() - start) / 1_000_000L;
            String message = summarizeException(ex);
            String failureMsg = "Selenium WebDriver unavailable or failed: " + message;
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
                    failureMsg,
                    null,
                    UiFailureCategory.classify(false, 0, List.of(), failureMsg, List.of()),
                    List.of(),
                    null,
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

    private String executeSteps(
            WebDriver driver,
            String baseUrl,
            List<UiJourneyStep> steps,
            List<HealedLocatorEvent> healedLocators,
            List<String> stepOutcomes) {
        if (steps == null || steps.isEmpty()) {
            if (config.executeMultiStepJourney()) {
                try {
                    List<WebElement> forms = driver.findElements(By.cssSelector("form"));
                    stepOutcomes.add("FORM_SCAN detected=" + (forms == null ? 0 : forms.size()));
                    List<WebElement> links = driver.findElements(By.cssSelector("a[href]"));
                    if (links != null && !links.isEmpty()) {
                        String href = links.getFirst().getAttribute("href");
                        if (href != null && (href.startsWith("http://") || href.startsWith("https://"))) {
                            scopeValidator.accept(href);
                            driver.get(href);
                            stepOutcomes.add("AUTO_NAV " + href + " -> OK");
                            driver.get(baseUrl);
                        }
                    }
                } catch (RuntimeException ignored) {
                    // Best-effort navigation discovery under scope guard.
                }
            }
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
                    stepOutcomes.add("NAVIGATE " + step.value());
                }
                case "FILL" -> {
                    WebElement input = findWithHealing(driver, step.selector(), action, healedLocators);
                    if (input == null) {
                        stepOutcomes.add("FAIL FILL " + step.selector());
                        return "Missing selector during FILL: " + step.selector();
                    }
                    input.clear();
                    input.sendKeys(step.value() == null ? "" : step.value());
                    stepOutcomes.add("FILL " + step.selector());
                }
                case "CLICK" -> {
                    WebElement target = findWithHealing(driver, step.selector(), action, healedLocators);
                    if (target == null) {
                        stepOutcomes.add("FAIL CLICK " + step.selector());
                        return "Missing selector during CLICK: " + step.selector();
                    }
                    target.click();
                    stepOutcomes.add("CLICK " + step.selector());
                }
                case "WAIT_SELECTOR" -> {
                    WebElement target = findWithHealing(driver, step.selector(), action, healedLocators);
                    if (target == null) {
                        stepOutcomes.add("FAIL WAIT_SELECTOR " + step.selector());
                        return "Timeout waiting for selector: " + step.selector();
                    }
                    stepOutcomes.add("WAIT_SELECTOR " + step.selector());
                }
                case "SUBMIT" -> {
                    WebElement submit = findWithHealing(driver, step.selector(), action, healedLocators);
                    if (submit == null) {
                        stepOutcomes.add("FAIL SUBMIT " + step.selector());
                        return "Missing selector during SUBMIT: " + step.selector();
                    }
                    submit.submit();
                    stepOutcomes.add("SUBMIT " + step.selector());
                }
                case "ASSERT_TEXT" -> {
                    String css = (step.selector() == null || step.selector().isBlank()) ? "body" : step.selector();
                    String observed = driver.findElement(By.cssSelector(css)).getText();
                    String expected = step.expectedText() == null ? "" : step.expectedText();
                    if (observed == null || !observed.contains(expected)) {
                        stepOutcomes.add("FAIL ASSERT_TEXT " + css);
                        return "Journey assertion failed: expected '" + expected + "' inside " + css;
                    }
                    stepOutcomes.add("ASSERT_TEXT " + css);
                }
                default -> {
                    return "Unsupported Selenium journey step action: " + action;
                }
            }
        }
        return null;
    }

    private static int readObservedHttpStatus(WebDriver driver) {
        if (!(driver instanceof JavascriptExecutor js)) {
            return 0;
        }
        try {
            Object raw = js.executeScript(
                    "var nav = performance && performance.getEntriesByType"
                            + " ? performance.getEntriesByType('navigation') : [];"
                            + "return nav && nav.length && typeof nav[0].responseStatus === 'number'"
                            + " ? nav[0].responseStatus : 0;");
            return raw instanceof Number n ? n.intValue() : 0;
        } catch (RuntimeException ignored) {
            return 0;
        }
    }

    private static void collectBrowserErrors(WebDriver driver, List<String> consoleErrors) {
        try {
            WebDriver.Options opts = driver.manage();
            if (opts != null && opts.logs() != null) {
                LogEntries entries = opts.logs().get(LogType.BROWSER);
                if (entries != null) {
                    for (LogEntry entry : entries) {
                        if (entry != null && entry.getLevel() != null
                                && entry.getLevel().intValue() >= Level.SEVERE.intValue()
                                && entry.getMessage() != null && !entry.getMessage().isBlank()) {
                            consoleErrors.add(entry.getMessage());
                        }
                    }
                }
            }
        } catch (RuntimeException ignored) {
            // Mocked WebDriver proxies or drivers without LogType.BROWSER skip log capture.
        }
        if (!(driver instanceof JavascriptExecutor js)) {
            return;
        }
        try {
            Object raw = js.executeScript("return window.__sentinelxErrors || [];");
            if (raw instanceof List<?> items) {
                for (Object item : items) {
                    if (item != null && !item.toString().isBlank()) {
                        consoleErrors.add(item.toString());
                    }
                }
            }
        } catch (RuntimeException ignored) {
            // Mocked WebDriver proxies or restricted contexts ignore JS inspection.
        }
    }

    private WebElement findWithHealing(
            WebDriver driver,
            String rawSelector,
            String action,
            List<HealedLocatorEvent> healedLocators) {
        if (rawSelector == null || rawSelector.isBlank()) {
            return null;
        }
        String pageSource = driver.getPageSource();
        List<SelfHealingLocatorSupport.LocatorCandidate> candidates =
                SelfHealingLocatorSupport.buildCandidates(rawSelector, action, pageSource);
        for (SelfHealingLocatorSupport.LocatorCandidate candidate : candidates) {
            try {
                List<WebElement> matches = driver.findElements(By.cssSelector(candidate.selector()));
                if (matches != null && !matches.isEmpty()) {
                    if (!"PRIMARY".equals(candidate.strategy())) {
                        healedLocators.add(new HealedLocatorEvent(
                                rawSelector,
                                candidate.selector(),
                                candidate.strategy(),
                                candidate.confidence(),
                                "Primary selector absent in DOM; resolved via " + candidate.strategy()));
                    }
                    return matches.getFirst();
                }
            } catch (WebDriverException ignored) {
                // Ignore unsupported CSS candidate and evaluate remaining semantic candidates.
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
