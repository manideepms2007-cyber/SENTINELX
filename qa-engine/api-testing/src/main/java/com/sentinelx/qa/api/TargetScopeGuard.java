package com.sentinelx.qa.api;

import java.net.URI;
import java.util.Set;

/**
 * Enforces authorized-target-only scope before any automated QA or API security probe runs.
 */
public final class TargetScopeGuard {

    private static final Set<String> DEFAULT_LOCAL_HOSTS = Set.of(
            "localhost",
            "127.0.0.1",
            "juice-shop",
            "sentinelx-backend");

    private final Set<String> allowedHosts;

    public TargetScopeGuard(Set<String> allowedHosts) {
        this.allowedHosts = Set.copyOf(allowedHosts);
    }

    public static TargetScopeGuard localLabOnly() {
        return new TargetScopeGuard(DEFAULT_LOCAL_HOSTS);
    }

    public void assertAuthorized(String targetUrl) {
        URI uri = URI.create(targetUrl);
        String scheme = uri.getScheme();
        if (scheme == null || (!scheme.equalsIgnoreCase("http") && !scheme.equalsIgnoreCase("https"))) {
            throw new IllegalArgumentException("Unsupported target scheme: " + scheme);
        }
        String host = uri.getHost();
        if (host == null || !allowedHosts.contains(host.toLowerCase())) {
            throw new SecurityException("Blocked unauthorized target host: " + host);
        }
    }
}

