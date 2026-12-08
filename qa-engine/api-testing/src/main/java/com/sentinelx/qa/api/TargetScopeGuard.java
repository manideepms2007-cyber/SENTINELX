package com.sentinelx.qa.api;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Enforces authorized-target-only scope before any automated QA or API security probe runs.
 */
public final class TargetScopeGuard {

    private static final Set<String> DEFAULT_LOCAL_HOSTS = Set.of(
            "localhost",
            "127.0.0.1",
            "::1",
            "juice-shop",
            "sentinelx-backend");

    private static final Set<String> BLOCKED_METADATA_HOSTS = Set.of(
            "169.254.169.254",
            "100.100.100.200",
            "0.0.0.0",
            "::",
            "[::]",
            "metadata.google.internal",
            "metadata.azure.internal",
            "metadata.tencentyun.com");

    private static final Pattern HEX_OR_INT_HOST = Pattern.compile("^(?:0x[0-9a-f]+|\\d+)$", Pattern.CASE_INSENSITIVE);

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
        String bareHost = normalizedHost.startsWith("[") && normalizedHost.endsWith("]")
                ? normalizedHost.substring(1, normalizedHost.length() - 1)
                : normalizedHost;
        if (BLOCKED_METADATA_HOSTS.contains(bareHost) || bareHost.startsWith("169.254.")) {
            throw new SecurityException("Blocked metadata or unspecified host: " + bareHost);
        }
        if (HEX_OR_INT_HOST.matcher(bareHost).matches()) {
            throw new SecurityException("Blocked obfuscated numeric host: " + bareHost);
        }
        if (isBlockedIpOrDnsRebind(bareHost)) {
            throw new SecurityException("Blocked non-routable, CGNAT, ULA, or DNS-rebound IP for host: " + bareHost);
        }
        if (!allowedHosts.contains(normalizedHost) && !allowedHosts.contains(bareHost)) {
            throw new SecurityException("Blocked unauthorized target host: " + host);
        }
    }

    private static boolean isBlockedIpOrDnsRebind(String host) {
        if (isIpLiteral(host)) {
            try {
                return isUnsafeAddress(InetAddress.getByName(host), true);
            } catch (UnknownHostException ex) {
                return true;
            }
        }
        if (DEFAULT_LOCAL_HOSTS.contains(host) || host.endsWith(".local") || host.endsWith(".localhost")) {
            return false;
        }
        try {
            for (InetAddress resolved : InetAddress.getAllByName(host)) {
                if (isUnsafeAddress(resolved, false)) {
                    return true;
                }
            }
        } catch (UnknownHostException ignored) {
            // Unresolvable synthetic/offline test hosts fall through to strict allowlist comparison.
        }
        return false;
    }

    private static boolean isIpLiteral(String host) {
        return host.contains(":") || host.matches("^\\d{1,3}(?:\\.\\d{1,3}){3}$");
    }

    private static boolean isUnsafeAddress(InetAddress addr, boolean allowLoopback) {
        if (addr.isAnyLocalAddress() || addr.isLinkLocalAddress() || addr.isMulticastAddress()) {
            return true;
        }
        if (!allowLoopback && (addr.isLoopbackAddress() || addr.isSiteLocalAddress())) {
            return true;
        }
        byte[] raw = addr.getAddress();
        if (raw.length == 4) {
            int b0 = raw[0] & 0xFF;
            int b1 = raw[1] & 0xFF;
            if (b0 == 100 && b1 >= 64 && b1 <= 127) {
                return true;
            }
            if (b0 == 169 && b1 == 254) {
                return true;
            }
        }
        if (addr instanceof Inet6Address) {
            int firstByte = raw[0] & 0xFE;
            if (firstByte == 0xFC) {
                return true;
            }
        }
        return false;
    }
}
