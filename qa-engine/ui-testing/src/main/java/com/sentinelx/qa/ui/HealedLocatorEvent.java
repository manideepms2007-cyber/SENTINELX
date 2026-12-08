package com.sentinelx.qa.ui;

/**
 * Audit record emitted when a brittle UI selector is safely resolved via a semantic fallback candidate.
 */
public record HealedLocatorEvent(
        String originalSelector,
        String healedSelector,
        String strategy,
        double confidence,
        String note) {
}
