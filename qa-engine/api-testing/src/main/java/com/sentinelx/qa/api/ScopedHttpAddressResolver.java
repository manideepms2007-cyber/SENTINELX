package com.sentinelx.qa.api;

import java.net.ConnectException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;

/**
 * Resolves safe dual-stack alternate URIs and readable error messages after target scope validation.
 */
public final class ScopedHttpAddressResolver {

    private ScopedHttpAddressResolver() {
    }

    /**
     * Returns alternate resolved IP URIs for dual-stack hosts without crossing loopback/private scope boundaries.
     */
    public static List<URI> resolveAlternateUris(URI targetUri) {
        if (targetUri == null || targetUri.getHost() == null || targetUri.getHost().isBlank()) {
            return List.of();
        }
        try {
            InetAddress[] resolved = InetAddress.getAllByName(targetUri.getHost());
            if (resolved.length <= 1) {
                return List.of();
            }
            boolean primaryLoopback = resolved[0].isLoopbackAddress();
            boolean primarySiteLocal = resolved[0].isSiteLocalAddress();
            List<URI> alternates = new ArrayList<>();
            for (int i = 1; i < resolved.length; i++) {
                InetAddress candidate = resolved[i];
                if (!isSameOrSafeAddressScope(candidate, primaryLoopback, primarySiteLocal)) {
                    continue;
                }
                String hostAddr = stripIpv6Zone(candidate.getHostAddress());
                String hostToken = candidate instanceof Inet6Address ? "[" + hostAddr + "]" : hostAddr;
                alternates.add(new URI(
                        targetUri.getScheme(),
                        targetUri.getUserInfo(),
                        hostToken,
                        targetUri.getPort(),
                        targetUri.getPath(),
                        targetUri.getQuery(),
                        targetUri.getFragment()));
            }
            return List.copyOf(alternates);
        } catch (UnknownHostException | URISyntaxException ignored) {
            return List.of();
        }
    }

    public static boolean hasConnectCause(Throwable throwable) {
        Throwable cursor = throwable;
        while (cursor != null) {
            if (cursor instanceof ConnectException) {
                return true;
            }
            cursor = cursor.getCause();
        }
        return false;
    }

    public static String describeThrowable(Throwable ex) {
        if (ex == null) {
            return "Unknown error";
        }
        String message = ex.getMessage();
        if (message != null && !message.isBlank()) {
            return message;
        }
        Throwable cause = ex.getCause();
        if (cause != null && cause.getMessage() != null && !cause.getMessage().isBlank()) {
            return ex.getClass().getSimpleName() + ": " + cause.getMessage();
        }
        return ex.getClass().getSimpleName();
    }

    private static boolean isSameOrSafeAddressScope(
            InetAddress candidate,
            boolean primaryLoopback,
            boolean primarySiteLocal) {
        if (candidate.isLinkLocalAddress()
                || candidate.isAnyLocalAddress()
                || candidate.isMulticastAddress()) {
            return false;
        }
        if (candidate.isLoopbackAddress() && !primaryLoopback) {
            return false;
        }
        return !candidate.isSiteLocalAddress() || primaryLoopback || primarySiteLocal;
    }

    private static String stripIpv6Zone(String address) {
        int zoneIdx = address.indexOf('%');
        return zoneIdx >= 0 ? address.substring(0, zoneIdx) : address;
    }
}
