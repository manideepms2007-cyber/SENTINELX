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
        boolean enableBrowserCapture,
        boolean captureTrace,
        boolean executeMultiStepJourney) {

    public UiDriverConfig(
            String browser,
            boolean headless,
            String baseUrl,
            Duration defaultTimeout) {
        this(browser, headless, baseUrl, defaultTimeout, true, false, false);
    }

    public UiDriverConfig(
            String browser,
            boolean headless,
            String baseUrl,
            Duration defaultTimeout,
            boolean enableBrowserCapture) {
        this(browser, headless, baseUrl, defaultTimeout, enableBrowserCapture, false, false);
    }

    public UiDriverConfig withTraceAndJourney(boolean traceEnabled, boolean journeyEnabled) {
        return new UiDriverConfig(
                browser, headless, baseUrl, defaultTimeout, enableBrowserCapture, traceEnabled, journeyEnabled);
    }

    public static UiDriverConfig defaultLocalConfig() {
        return new UiDriverConfig("chrome", true, "http://localhost:5173", Duration.ofSeconds(10), true, false, false);
    }
}

