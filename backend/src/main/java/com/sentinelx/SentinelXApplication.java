package com.sentinelx;

import java.util.TimeZone;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Entry point for the SentinelX Modular Monolith Control Plane.
 */
@SpringBootApplication
public class SentinelXApplication {

    public static void main(String[] args) {
        TimeZone.setDefault(TimeZone.getTimeZone("UTC"));
        SpringApplication.run(SentinelXApplication.class, args);
    }
}
