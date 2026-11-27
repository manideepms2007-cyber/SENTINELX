package com.sentinelx.qa.api;

import java.net.URI;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Locale;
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

    private static final Set<String> BLOCKED_METADATA_HOSTS = Set.of(
            "169.254.169.254",
            "100.100.100.200",
            "0.0.0.0",
            "::",
            "[::]",
            "metadata.google.internal",
            "metadata.azure.internal");

    private final Set<String> allowedHosts;

    public TargetScopeGuard(Set<String> allowedHosts) {
        Set<String> normalized = new LinkedHashSet<>();
        for (String host : allowedHosts) {
            if (host != null && !host.isBlank()) {
                normalized.add(host.trim().toLowerCase(Locale.ROOT));
            }
        }
        this.allowedHosts = Set.copyOf(normalized);
    }

    public static TargetScopeGuard localLabOnly() {
        return new TargetScopeGuard(DEFAULT_LOCAL_HOSTS);
    }

    /**
     * Builds a guard from hostnames or full HTTP(S) URLs returned by the Control Plane allowlist API.
     */
    public static TargetScopeGuard fromAuthorizedTargets(Collection<String> authorizedTargets) {
        Set<String> hosts = new LinkedHashSet<>();
        if (authorizedTargets != null) {
            for (String entry : authorizedTargets) {
                if (entry == null || entry.isBlank()) {
                    continue;
                }
                String trimmed = entry.trim();
                if (trimmed.contains("://")) {
                    URI uri = URI.create(trimmed);
                    if (uri.getHost() != null && !uri.getHost().isBlank()) {
                        hosts.add(uri.getHost().toLowerCase(Locale.ROOT));
                    }
                } else {
                    hosts.add(trimmed.toLowerCase(Locale.ROOT));
                }
            }
        }
        return new TargetScopeGuard(hosts);
    }

    public void assertAuthorized(String targetUrl) {
        if (targetUrl == null || targetUrl.isBlank()) {
            throw new IllegalArgumentException("Target URL must not be blank");
        }
        URI uri = URI.create(targetUrl.trim());
        String scheme = uri.getScheme();
        if (scheme == null || (!scheme.equalsIgnoreCase("http") && !scheme.equalsIgnoreCase("https"))) {
            throw new IllegalArgumentException("Unsupported target scheme: " + scheme);
        }
        if (uri.getRawUserInfo() != null) {
            throw new SecurityException("Blocked target URL containing embedded credentials");
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException("Missing target hostname");
        }
        String normalizedHost = host.trim().toLowerCase(Locale.ROOT);
        if (BLOCKED_METADATA_HOSTS.contains(normalizedHost) || normalizedHost.startsWith("169.254.")) {
            throw new SecurityException("Blocked metadata or unspecified host: " + normalizedHost);
        }
        if (!allowedHosts.contains(normalizedHost)) {
            throw new SecurityException("Blocked unauthorized target host: " + host);
        }
    }
}
