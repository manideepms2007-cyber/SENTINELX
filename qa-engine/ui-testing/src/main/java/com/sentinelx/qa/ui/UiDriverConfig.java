package com.sentinelx.qa.ui;

import java.time.Duration;

/**
 * Immutable runtime configuration for SentinelX UI automation drivers (expanded in Phase 4).
 */
public record UiDriverConfig(
        String browser,
        boolean headless,
        String baseUrl,
        Duration defaultTimeout,
        boolean enableBrowserCapture) {

    public UiDriverConfig(
            String browser,
            boolean headless,
            String baseUrl,
            Duration defaultTimeout) {
        this(browser, headless, baseUrl, defaultTimeout, true);
    }

    public static UiDriverConfig defaultLocalConfig() {
        return new UiDriverConfig("chrome", true, "http://localhost:5173", Duration.ofSeconds(10), true);
    }
}

