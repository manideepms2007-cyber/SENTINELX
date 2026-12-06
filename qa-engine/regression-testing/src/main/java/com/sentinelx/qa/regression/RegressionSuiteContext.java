package com.sentinelx.qa.regression;

import com.sentinelx.qa.api.TargetScopeGuard;
import com.sentinelx.qa.ui.UiDriverConfig;

/**
 * Coordinates regression suite metadata across UI and API QA modules.
 */
public record RegressionSuiteContext(
        String suiteName,
        UiDriverConfig uiConfig,
        TargetScopeGuard scopeGuard) {

    public static RegressionSuiteContext smokeContext() {
        return new RegressionSuiteContext(
                "default-smoke-suite",
                UiDriverConfig.defaultLocalConfig(),
                TargetScopeGuard.localLabOnly());
    }
}

