package com.sentinelx.qa.ui;

import org.testng.Assert;
import org.testng.annotations.Test;

public class UiDriverConfigTest {

    @Test
    public void defaultConfigUsesHeadlessChromeAndLocalhost() {
        UiDriverConfig config = UiDriverConfig.defaultLocalConfig();
        Assert.assertEquals(config.browser(), "chrome");
        Assert.assertTrue(config.headless());
        Assert.assertEquals(config.baseUrl(), "http://localhost:5173");
        Assert.assertEquals(config.defaultTimeout().toSeconds(), 10L);
    }
}

