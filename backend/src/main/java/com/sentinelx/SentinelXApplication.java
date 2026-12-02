package com.sentinelx;

import java.util.TimeZone;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Entry point for the SentinelX Modular Monolith Control Plane.
 *
 * <p>Store-specific Spring Data repository scanning is configured in
 * {@link com.sentinelx.persistence.PersistenceRepositoryConfiguration} so MVC web slices remain isolated.
 */
@SpringBootApplication
public class SentinelXApplication {

    public static void main(String[] args) {
        TimeZone.setDefault(TimeZone.getTimeZone("UTC"));
        System.setProperty("com.zaxxer.hikari.aliveBypassWindowMs", "-1");
        SpringApplication.run(SentinelXApplication.class, args);
    }
}
