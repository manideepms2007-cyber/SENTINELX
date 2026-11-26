package com.sentinelx.qa.api;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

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
    void blocksUnauthorizedExternalHosts() {
        assertThrows(SecurityException.class, () -> guard.assertAuthorized("https://example.com"));
        assertThrows(SecurityException.class, () -> guard.assertAuthorized("http://192.0.2.10/admin"));
    }

    @Test
    void rejectsUnsupportedSchemes() {
        assertThrows(IllegalArgumentException.class, () -> guard.assertAuthorized("ftp://localhost:21"));
    }
}

