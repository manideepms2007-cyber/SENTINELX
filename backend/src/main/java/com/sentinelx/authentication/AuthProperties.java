package com.sentinelx.authentication;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.validation.annotation.Validated;

/**
 * Externalized JWT and account lockout configuration properties.
 */
@Component
@Validated
@ConfigurationProperties(prefix = "sentinelx.auth")
public class AuthProperties {

    private final Jwt jwt = new Jwt();
    private final Lockout lockout = new Lockout();

    public Jwt getJwt() {
        return jwt;
    }

    public Lockout getLockout() {
        return lockout;
    }

    public static class Jwt {
        @NotBlank
        private String issuer = "sentinelx-control-plane";

        @NotBlank
        @Size(min = 32, message = "JWT secret must be at least 32 characters")
        private String secret = "sentinelx-local-dev-only-jwt-secret-key-min-32-chars";

        @Min(60)
        private long accessExpirationSeconds = 900;

        @Min(300)
        private long refreshExpirationSeconds = 604800;

        public String getIssuer() {
            return issuer;
        }

        public void setIssuer(String issuer) {
            this.issuer = issuer;
        }

        public String getSecret() {
            return secret;
        }

        public void setSecret(String secret) {
            this.secret = secret;
        }

        public long getAccessExpirationSeconds() {
            return accessExpirationSeconds;
        }

        public void setAccessExpirationSeconds(long accessExpirationSeconds) {
            this.accessExpirationSeconds = accessExpirationSeconds;
        }

        public long getRefreshExpirationSeconds() {
            return refreshExpirationSeconds;
        }

        public void setRefreshExpirationSeconds(long refreshExpirationSeconds) {
            this.refreshExpirationSeconds = refreshExpirationSeconds;
        }
    }

    public static class Lockout {
        @Min(1)
        private int maxFailedAttempts = 5;

        @Min(1)
        private long durationMinutes = 15;

        public int getMaxFailedAttempts() {
            return maxFailedAttempts;
        }

        public void setMaxFailedAttempts(int maxFailedAttempts) {
            this.maxFailedAttempts = maxFailedAttempts;
        }

        public long getDurationMinutes() {
            return durationMinutes;
        }

        public void setDurationMinutes(long durationMinutes) {
            this.durationMinutes = durationMinutes;
        }
    }
}
