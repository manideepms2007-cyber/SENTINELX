package com.sentinelx.qa.ui;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Provides multi-strategy semantic locator fallback chains and compact ARIA/DOM structural digests.
 */
public final class SelfHealingLocatorSupport {

    private static final Pattern TOKEN_PATTERN = Pattern.compile("[A-Za-z][A-Za-z0-9]{1,}");
    private static final Pattern TAG_PATTERN = Pattern.compile(
            "<(header|nav|main|footer|section|form|h1|h2|button|a|input|select|textarea)\\b([^>]*)>",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern STRUCTURAL_NOISE_ATTRS = Pattern.compile(
            "\\s+(class|style|nonce|data-reactid)=['\"][^'\"]*['\"]",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern ROLE_ATTR_PATTERN = Pattern.compile(
            "\\brole\\s*=\\s*['\"]([^'\"]+)['\"]",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern ARIA_LABEL_PATTERN = Pattern.compile(
            "\\baria-label\\s*=\\s*['\"]([^'\"]+)['\"]",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern ID_PATTERN = Pattern.compile(
            "\\bid\\s*=\\s*['\"]([^'\"]+)['\"]",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern TESTID_PATTERN = Pattern.compile(
            "\\bdata-testid\\s*=\\s*['\"]([^'\"]+)['\"]",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern NAME_PATTERN = Pattern.compile(
            "\\bname\\s*=\\s*['\"]([^'\"]+)['\"]",
            Pattern.CASE_INSENSITIVE);
    private static final Set<String> STOP_TOKENS = Set.of(
            "button", "input", "submit", "click", "form", "div", "span", "type", "text",
            "data", "testid", "aria", "label", "name", "class", "placeholder", "has");

    private SelfHealingLocatorSupport() {
    }

    /**
     * Candidate locator proposal with strategy classification and heuristic confidence.
     */
    public record LocatorCandidate(
            String selector,
            String strategy,
            double confidence) {
    }

    /**
     * Builds ordered fallback CSS/attribute locator candidates derived from a broken selector and current HTML DOM.
     */
    public static List<LocatorCandidate> buildCandidates(
            String rawSelector,
            String action,
            String htmlSnapshot) {
        if (rawSelector == null || rawSelector.isBlank()) {
            return List.of();
        }
        String trimmed = rawSelector.trim();
        String normalizedAction = action == null ? "" : action.trim().toUpperCase(Locale.ROOT);
        List<LocatorCandidate> ordered = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();

        addCandidate(ordered, seen, trimmed, "PRIMARY", 1.0);

        List<String> semanticTokens = extractSemanticTokens(trimmed);
        String html = htmlSnapshot == null ? "" : htmlSnapshot;

        if (!html.isEmpty() && !semanticTokens.isEmpty()) {
            scanDomAttributes(html, normalizedAction, semanticTokens, ordered, seen);
        }

        for (String token : semanticTokens) {
            String safeToken = escapeSelectorValue(token);
            addCandidate(ordered, seen, "[data-testid*='" + safeToken + "']", "TESTID_TOKEN", 0.86);
            addCandidate(ordered, seen, "[aria-label*='" + safeToken + "' i]", "ARIA_LABEL_TOKEN", 0.84);
            addCandidate(ordered, seen, "[name*='" + safeToken + "' i]", "NAME_TOKEN", 0.80);
            if ("FILL".equals(normalizedAction)) {
                addCandidate(ordered, seen, "input[placeholder*='" + safeToken + "' i]", "PLACEHOLDER_TOKEN", 0.78);
                addCandidate(ordered, seen, "input[id*='" + safeToken + "' i]", "INPUT_ID_TOKEN", 0.76);
            } else {
                addCandidate(ordered, seen, "button[id*='" + safeToken + "' i]", "BUTTON_ID_TOKEN", 0.76);
            }
        }

        if ("SUBMIT".equals(normalizedAction)) {
            addCandidate(ordered, seen, "button[type='submit']", "ROLE_SUBMIT_BUTTON", 0.74);
            addCandidate(ordered, seen, "input[type='submit']", "ROLE_SUBMIT_INPUT", 0.72);
            addCandidate(ordered, seen, "form button", "FORM_PRIMARY_BUTTON", 0.68);
        } else if ("CLICK".equals(normalizedAction)) {
            for (String token : semanticTokens) {
                addCandidate(ordered, seen, "[role='button'][aria-label*='" + escapeSelectorValue(token) + "' i]",
                        "ROLE_BUTTON_ARIA", 0.81);
            }
        }
        return ordered;
    }

    /**
     * Generates a compact ARIA landmark & interactive structure summary for deterministic triage without pixel bloat.
     */
    public static String buildAriaSummary(String html, String title) {
        String source = html == null ? "" : html;
        int landmarks = 0;
        int headings = 0;
        int forms = 0;
        int controls = 0;
        List<String> controlHints = new ArrayList<>();

        Matcher m = TAG_PATTERN.matcher(source);
        while (m.find()) {
            String tag = m.group(1).toLowerCase(Locale.ROOT);
            String attrs = m.group(2);
            switch (tag) {
                case "header", "nav", "main", "footer", "section" -> landmarks++;
                case "h1", "h2" -> headings++;
                case "form" -> forms++;
                case "button", "a", "input", "select", "textarea" -> {
                    controls++;
                    if (controlHints.size() < 6) {
                        String hint = extractHint(attrs);
                        if (hint != null) {
                            controlHints.add(tag + "[" + hint + "]");
                        }
                    }
                }
                default -> {
                    // Ignored structural tag.
                }
            }
        }
        String safeTitle = title == null || title.isBlank() ? "(untitled)" : title.trim();
        return "title=" + safeTitle + ";landmarks=" + landmarks + ";headings=" + headings
                + ";forms=" + forms + ";controls=" + controls
                + (controlHints.isEmpty() ? "" : ";sample=" + String.join(",", controlHints));
    }

    /**
     * Computes a stable SHA-256 hex digest over structural DOM landmarks & form controls (ignoring class/style churn).
     */
    public static String computeDomDigest(String html) {
        if (html == null || html.isBlank()) {
            return null;
        }
        StringBuilder skeleton = new StringBuilder();
        Matcher m = TAG_PATTERN.matcher(html);
        while (m.find()) {
            String tag = m.group(1).toLowerCase(Locale.ROOT);
            String strippedAttrs = STRUCTURAL_NOISE_ATTRS.matcher(m.group(2)).replaceAll("").trim();
            skeleton.append('<').append(tag);
            if (!strippedAttrs.isEmpty()) {
                String role = firstGroup(ROLE_ATTR_PATTERN, strippedAttrs);
                String name = firstGroup(NAME_PATTERN, strippedAttrs);
                String type = extractInputType(strippedAttrs);
                if (role != null) {
                    skeleton.append(" role=").append(role);
                }
                if (name != null) {
                    skeleton.append(" name=").append(name);
                }
                if (type != null) {
                    skeleton.append(" type=").append(type);
                }
            }
            skeleton.append('>');
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(skeleton.toString().getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder();
            for (int i = 0; i < 8 && i < digest.length; i++) {
                hex.append(String.format("%02x", digest[i]));
            }
            return "dom-" + hex;
        } catch (NoSuchAlgorithmException ex) {
            return null;
        }
    }

    private static void scanDomAttributes(
            String html,
            String action,
            List<String> tokens,
            List<LocatorCandidate> ordered,
            Set<String> seen) {
        Matcher m = TAG_PATTERN.matcher(html);
        while (m.find()) {
            String tag = m.group(1).toLowerCase(Locale.ROOT);
            if ("FILL".equals(action) && !tag.equals("input") && !tag.equals("textarea") && !tag.equals("select")) {
                continue;
            }
            if ("CLICK".equals(action) && !tag.equals("button") && !tag.equals("a") && !tag.equals("input")) {
                continue;
            }
            String attrs = m.group(2);
            String testId = firstGroup(TESTID_PATTERN, attrs);
            if (testId != null && matchesAnyToken(testId, tokens)) {
                addCandidate(ordered, seen, "[data-testid='" + escapeSelectorValue(testId) + "']",
                        "DOM_EXACT_TESTID", 0.94);
            }
            String ariaLabel = firstGroup(ARIA_LABEL_PATTERN, attrs);
            if (ariaLabel != null && matchesAnyToken(ariaLabel, tokens)) {
                addCandidate(ordered, seen, tag + "[aria-label='" + escapeSelectorValue(ariaLabel) + "']",
                        "DOM_EXACT_ARIA", 0.92);
            }
            String elemId = firstGroup(ID_PATTERN, attrs);
            if (elemId != null && matchesAnyToken(elemId, tokens)) {
                addCandidate(ordered, seen, "#" + elemId, "DOM_SEMANTIC_ID", 0.90);
            }
            String elemName = firstGroup(NAME_PATTERN, attrs);
            if (elemName != null && matchesAnyToken(elemName, tokens)) {
                addCandidate(ordered, seen, tag + "[name='" + escapeSelectorValue(elemName) + "']",
                        "DOM_EXACT_NAME", 0.88);
            }
        }
    }

    private static List<String> extractSemanticTokens(String selector) {
        List<String> result = new ArrayList<>();
        Matcher m = TOKEN_PATTERN.matcher(selector);
        while (m.find()) {
            String raw = m.group().toLowerCase(Locale.ROOT);
            if (!STOP_TOKENS.contains(raw) && !raw.matches("v\\d+") && raw.length() >= 3) {
                result.add(raw);
            }
        }
        return result;
    }

    private static boolean matchesAnyToken(String candidate, List<String> tokens) {
        String lower = candidate.toLowerCase(Locale.ROOT);
        for (String tok : tokens) {
            if (lower.contains(tok)) {
                return true;
            }
        }
        return false;
    }

    private static String extractHint(String attrs) {
        String testId = firstGroup(TESTID_PATTERN, attrs);
        if (testId != null) {
            return "testid=" + testId;
        }
        String aria = firstGroup(ARIA_LABEL_PATTERN, attrs);
        if (aria != null) {
            return "aria=" + aria;
        }
        String name = firstGroup(NAME_PATTERN, attrs);
        if (name != null) {
            return "name=" + name;
        }
        String id = firstGroup(ID_PATTERN, attrs);
        return id != null ? "id=" + id : null;
    }

    private static String extractInputType(String attrs) {
        Matcher m = Pattern.compile("\\btype\\s*=\\s*['\"]([^'\"]+)['\"]", Pattern.CASE_INSENSITIVE).matcher(attrs);
        return m.find() ? m.group(1) : null;
    }

    private static String firstGroup(Pattern pattern, String text) {
        Matcher m = pattern.matcher(text);
        return m.find() ? m.group(1) : null;
    }

    private static String escapeSelectorValue(String value) {
        return value.replace("'", "\\'");
    }

    private static void addCandidate(
            List<LocatorCandidate> ordered,
            Set<String> seen,
            String selector,
            String strategy,
            double confidence) {
        if (selector != null && !selector.isBlank() && seen.add(selector)) {
            ordered.add(new LocatorCandidate(selector, strategy, confidence));
        }
    }
}
