package com.sentinelx.qa.regression;

import org.testng.Assert;
import org.testng.annotations.Test;

public class RegressionSuiteContextTest {

    @Test
    public void smokeContextValidatesLocalUiBaseUrlAgainstScopeGuard() {
        RegressionSuiteContext context = RegressionSuiteContext.smokeContext();
        Assert.assertEquals(context.suiteName(), "phase1-smoke-suite");
        context.scopeGuard().assertAuthorized(context.uiConfig().baseUrl());
    }
}

