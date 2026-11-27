package com.sentinelx.qa.api;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import org.junit.jupiter.api.Test;

class TargetScopeGuardTest {

    private final TargetScopeGuard guard = TargetScopeGuard.localLabOnly();

    @Test
    void allowsAuthorizedLocalLabTargets() {
        assertDoesNotThrow(() -> guard.assertAuthorized("http://localhost:8080/api/v1/system/status"));
        assertDoesNotThrow(() -> guard.assertAuthorized("http://127.0.0.1:3001"));
        assertDoesNotThrow(() -> guard.assertAuthorized("http://juice-shop:3000"));
    }

    @Test
    void blocksUnauthorizedExternalHostsAndSubdomainSpoofing() {
        assertThrows(SecurityException.class, () -> guard.assertAuthorized("https://example.com"));
        assertThrows(SecurityException.class, () -> guard.assertAuthorized("http://192.0.2.10/admin"));
        assertThrows(SecurityException.class, () -> guard.assertAuthorized("http://localhost.attacker.test"));
    }

    @Test
    void blocksMetadataIpsEmbeddedCredentialsAndUnsupportedSchemes() {
        assertThrows(SecurityException.class, () -> guard.assertAuthorized("http://169.254.169.254/latest/meta-data"));
        assertThrows(SecurityException.class, () -> guard.assertAuthorized("http://user:pass@localhost:3001"));
        assertThrows(IllegalArgumentException.class, () -> guard.assertAuthorized("ftp://localhost:21"));
    }

    @Test
    void supportsDynamicControlPlaneAllowlistSyncWithoutAllowingMetadataBypass() {
        TargetScopeGuard synced = TargetScopeGuard.fromAuthorizedTargets(
                List.of("https://staging-app.internal.local:8443", "http://169.254.169.254"));
        assertDoesNotThrow(() -> synced.assertAuthorized("https://staging-app.internal.local/health"));
        assertThrows(SecurityException.class, () -> synced.assertAuthorized("http://169.254.169.254"));
    }
}
