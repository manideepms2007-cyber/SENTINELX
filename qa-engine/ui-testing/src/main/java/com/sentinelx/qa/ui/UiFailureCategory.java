package com.sentinelx.qa.ui;

import java.util.List;
import java.util.Locale;

/**
 * Classifies UI and functional execution failures into actionable root-cause triage buckets.
 */
public final class UiFailureCategory {

    public static final String NONE = "NONE";
    public static final String APP_DEFECT = "APP_DEFECT";
    public static final String LOCATOR_DRIFT = "LOCATOR_DRIFT";
    public static final String TIMING_FLAKE = "TIMING_FLAKE";
    public static final String INFRA_FLAKE = "INFRA_FLAKE";

    private UiFailureCategory() {
    }

    /**
     * Classifies a UI probe outcome based on HTTP status, runtime console errors, failure detail, and healing state.
     */
    public static String classify(
            boolean passed,
            int httpStatus,
            List<String> consoleErrors,
            String failureReason,
            List<HealedLocatorEvent> healedLocators) {
        if (passed) {
            return NONE;
        }
        String lower = failureReason == null ? "" : failureReason.toLowerCase(Locale.ROOT);
        if (httpStatus >= 500 || (httpStatus >= 400 && httpStatus < 500)
                || (consoleErrors != null && !consoleErrors.isEmpty())
                || lower.contains("assertion failed")
                || lower.contains("returned http 5")
                || lower.contains("returned http 4")) {
            return APP_DEFECT;
        }
        if (lower.contains("timeout") || lower.contains("timed out") || lower.contains("waiting for")) {
            return TIMING_FLAKE;
        }
        if (lower.contains("selector") || lower.contains("locator") || lower.contains("no such element")
                || lower.contains("missing element")) {
            return LOCATOR_DRIFT;
        }
        if (httpStatus == 0 || lower.contains("connect") || lower.contains("refused")
                || lower.contains("dns") || lower.contains("aborted") || lower.contains("failed:")) {
            return INFRA_FLAKE;
        }
        if (healedLocators != null && !healedLocators.isEmpty()) {
            return LOCATOR_DRIFT;
        }
        return APP_DEFECT;
    }
}
