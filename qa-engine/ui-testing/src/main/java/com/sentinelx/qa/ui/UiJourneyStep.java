package com.sentinelx.qa.ui;

/**
 * Declarative step inside a multi-step Playwright or Selenium browser user journey.
 */
public record UiJourneyStep(
        String action,
        String selector,
        String value,
        String expectedText) {
}
