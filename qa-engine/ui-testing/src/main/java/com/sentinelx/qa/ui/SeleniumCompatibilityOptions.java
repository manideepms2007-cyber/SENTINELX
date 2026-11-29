package com.sentinelx.qa.ui;

import java.util.Objects;
import org.openqa.selenium.chrome.ChromeOptions;
import org.openqa.selenium.edge.EdgeOptions;

/**
 * Configures hardened headless Selenium browser capabilities for cross-browser compatibility runs.
 */
public final class SeleniumCompatibilityOptions {

    private SeleniumCompatibilityOptions() {
    }

    public static ChromeOptions buildChromeOptions(UiDriverConfig config) {
        Objects.requireNonNull(config, "config must not be null");
        ChromeOptions options = new ChromeOptions();
        if (config.headless()) {
            options.addArguments("--headless=new");
        }
        options.addArguments(
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--window-size=1440,900");
        return options;
    }

    public static EdgeOptions buildEdgeOptions(UiDriverConfig config) {
        Objects.requireNonNull(config, "config must not be null");
        EdgeOptions options = new EdgeOptions();
        if (config.headless()) {
            options.addArguments("--headless=new");
        }
        options.addArguments(
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--window-size=1440,900");
        return options;
    }
}
