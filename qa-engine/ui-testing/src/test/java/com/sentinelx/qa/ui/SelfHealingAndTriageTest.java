package com.sentinelx.qa.ui;

import java.lang.reflect.Proxy;
import java.time.Duration;
import java.util.List;
import org.openqa.selenium.By;
import org.openqa.selenium.WebDriver;
import org.openqa.selenium.WebElement;
import org.testng.Assert;
import org.testng.annotations.Test;

public class SelfHealingAndTriageTest {

    @Test
    public void buildsSemanticCandidatesAndStableDomDigests() {
        String htmlV1 = """
                <!doctype html>
                <html lang="en">
                <head><title>Login Portal</title></head>
                <body>
                  <main>
                    <h1>Sign In</h1>
                    <form>
                      <input class="p-2 border-slate-700" data-testid="email-input" name="email" type="email" />
                      <button class="bg-lime-500" aria-label="Continue Login" type="submit">Continue</button>
                    </form>
                  </main>
                </body>
                </html>
                """;
        String htmlV1StyledRefactor = htmlV1
                .replace("p-2 border-slate-700", "p-4 rounded-xl border-cyan-500")
                .replace("bg-lime-500", "bg-emerald-600 shadow-lg");
        String htmlV2ExtraControl = htmlV1.replace(
                "<button",
                "<input type=\"password\" name=\"password\" /><button");

        String digest1 = SelfHealingLocatorSupport.computeDomDigest(htmlV1);
        String digestStyled = SelfHealingLocatorSupport.computeDomDigest(htmlV1StyledRefactor);
        String digestStructural = SelfHealingLocatorSupport.computeDomDigest(htmlV2ExtraControl);

        Assert.assertNotNull(digest1);
        Assert.assertEquals(digest1, digestStyled);
        Assert.assertNotEquals(digest1, digestStructural);

        String ariaSummary = SelfHealingLocatorSupport.buildAriaSummary(htmlV1, "Login Portal");
        Assert.assertTrue(ariaSummary.contains("landmarks=1"));
        Assert.assertTrue(ariaSummary.contains("forms=1"));
        Assert.assertTrue(ariaSummary.contains("controls=2"));

        List<SelfHealingLocatorSupport.LocatorCandidate> candidates =
                SelfHealingLocatorSupport.buildCandidates("#legacy-email-field", "FILL", htmlV1);
        Assert.assertFalse(candidates.isEmpty());
        Assert.assertTrue(candidates.stream()
                .anyMatch(c -> "[data-testid='email-input']".equals(c.selector())));
    }

    @Test
    public void classifiesFailuresAndSelfHealsSeleniumWithoutSilencingAssertions() {
        Assert.assertEquals(
                UiFailureCategory.classify(false, 502, List.of(), "HTTP 502", List.of()),
                UiFailureCategory.APP_DEFECT);
        Assert.assertEquals(
                UiFailureCategory.classify(false, 200, List.of(), "Missing selector during CLICK: #btn", List.of()),
                UiFailureCategory.LOCATOR_DRIFT);
        Assert.assertEquals(
                UiFailureCategory.classify(false, 200, List.of(), "Timeout waiting for selector #row", List.of()),
                UiFailureCategory.TIMING_FLAKE);
        Assert.assertEquals(
                UiFailureCategory.classify(false, 0, List.of(), "Connection refused", List.of()),
                UiFailureCategory.INFRA_FLAKE);

        String html = """
                <html lang="en"><head><title>Portal</title></head><body>
                <h1>Portal Home</h1>
                <form><input data-testid="email-input" name="email" type="email" />
                <button type="submit">Go</button></form>
                </body></html>
                """;
        WebElement element = (WebElement) Proxy.newProxyInstance(
                WebElement.class.getClassLoader(),
                new Class<?>[] {WebElement.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getText" -> "Wrong Heading";
                    case "clear", "click", "submit", "sendKeys" -> null;
                    default -> null;
                });

        WebDriver fakeDriver = createFakeDriver(html, element, "[data-testid='email-input']");
        UiDriverConfig cfg = new UiDriverConfig("chrome", true, "http://127.0.0.1:8080", Duration.ofSeconds(3), false);
        SeleniumWebDriverRunner runner = new SeleniumWebDriverRunner(cfg, null, s -> { }, () -> fakeDriver);

        UiProbeResult healedRun = runner.probeJourney(
                "http://127.0.0.1:8080/login",
                List.of(new UiJourneyStep("FILL", "#old-email-box", "qa@sentinelx.local", null)));
        Assert.assertTrue(healedRun.passed(), healedRun.failureReason());
        Assert.assertEquals(healedRun.healedLocators().size(), 1);
        Assert.assertEquals(healedRun.healedLocators().getFirst().originalSelector(), "#old-email-box");
        Assert.assertEquals(healedRun.healedLocators().getFirst().healedSelector(), "[data-testid='email-input']");
        Assert.assertNotNull(healedRun.domStructureDigest());

        UiProbeResult failedAssert = runner.probeJourney(
                "http://127.0.0.1:8080/login",
                List.of(
                        new UiJourneyStep("FILL", "#old-email-box", "qa@sentinelx.local", null),
                        new UiJourneyStep("ASSERT_TEXT", "h1", null, "Expected Dashboard")));
        Assert.assertFalse(failedAssert.passed());
        Assert.assertEquals(failedAssert.failureCategory(), UiFailureCategory.APP_DEFECT);
    }

    private static WebDriver createFakeDriver(String html, WebElement element, String matchingSelector) {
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
                        if (by.toString().contains(matchingSelector) || by.toString().contains("a, button")) {
                            yield List.of(element);
                        }
                        yield List.of();
                    }
                    default -> null;
                });
    }
}
