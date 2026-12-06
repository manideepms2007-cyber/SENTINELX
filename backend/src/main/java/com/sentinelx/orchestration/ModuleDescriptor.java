package com.sentinelx.orchestration;

/**
 * Metadata describing an architectural engine registered in SentinelX.
 */
public record ModuleDescriptor(
        String id,
        String name,
        String domain,
        String runtime,
        String status,
        String supportTier) {
}

