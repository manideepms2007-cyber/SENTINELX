package com.sentinelx.qa.ui;

import java.util.List;

/**
 * Result of an automated accessibility and mobile/browser compatibility audit on HTML DOM.
 */
public record AccessibilityAuditResult(
        int score,
        boolean hasLangAttribute,
        boolean hasTitle,
        boolean hasMainHeading,
        boolean hasViewportMeta,
        boolean hasHtml5Doctype,
        int imageCount,
        int imagesMissingAlt,
        int unlabeledInputs,
        List<String> accessibilityFindings,
        List<String> compatibilityFindings) {
}
