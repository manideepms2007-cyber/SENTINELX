package com.sentinelx.qa.ui;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Evaluates rendered or fetched HTML against core WCAG accessibility and cross-browser compatibility rules.
 */
public final class AccessibilityAnalyzer {

    private static final Pattern HTML_LANG_PATTERN =
            Pattern.compile("<html\\b[^>]*\\blang\\s*=\\s*['\"][^'\"]+['\"]", Pattern.CASE_INSENSITIVE);
    private static final Pattern TITLE_PATTERN =
            Pattern.compile("<title\\b[^>]*>(.*?)</title>", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    private static final Pattern H1_PATTERN =
            Pattern.compile("<h1\\b[^>]*>", Pattern.CASE_INSENSITIVE);
    private static final Pattern VIEWPORT_PATTERN =
            Pattern.compile("<meta\\b[^>]*name\\s*=\\s*['\"]viewport['\"][^>]*>", Pattern.CASE_INSENSITIVE);
    private static final Pattern IMG_PATTERN =
            Pattern.compile("<img\\b([^>]*)>", Pattern.CASE_INSENSITIVE);
    private static final Pattern ALT_ATTR_PATTERN =
            Pattern.compile("\\balt\\s*=\\s*['\"][^'\"]*['\"]", Pattern.CASE_INSENSITIVE);
    private static final Pattern INPUT_PATTERN =
            Pattern.compile("<(input|select|textarea)\\b([^>]*)>", Pattern.CASE_INSENSITIVE);
    private static final Pattern LABEL_ATTR_PATTERN =
            Pattern.compile("\\b(aria-label|aria-labelledby|title)\\s*=\\s*['\"][^'\"]+['\"]",
                    Pattern.CASE_INSENSITIVE);
    private static final Pattern ID_ATTR_PATTERN =
            Pattern.compile("\\bid\\s*=\\s*['\"]([^'\"]+)['\"]", Pattern.CASE_INSENSITIVE);
    private static final Pattern HIDDEN_TYPE_PATTERN =
            Pattern.compile("\\btype\\s*=\\s*['\"]hidden['\"]", Pattern.CASE_INSENSITIVE);

    private AccessibilityAnalyzer() {
    }

    public static AccessibilityAuditResult analyze(String html, String pageTitleOverride) {
        return analyze(html, pageTitleOverride, List.of());
    }

    public static AccessibilityAuditResult analyzeIfLoaded(
            String html,
            String pageTitleOverride,
            List<String> extraCompatibilityFindings) {
        if (html == null || html.isBlank()) {
            return null;
        }
        return analyze(html, pageTitleOverride, extraCompatibilityFindings);
    }

    public static AccessibilityAuditResult analyze(
            String html,
            String pageTitleOverride,
            List<String> extraCompatibilityFindings) {
        String source = html == null ? "" : html;
        String lower = source.toLowerCase(Locale.ROOT);

        boolean hasLang = HTML_LANG_PATTERN.matcher(source).find();
        boolean hasTitle = hasNonEmptyTitle(source, pageTitleOverride);
        boolean hasH1 = H1_PATTERN.matcher(source).find();
        boolean hasViewport = VIEWPORT_PATTERN.matcher(source).find();
        boolean hasDoctype = lower.contains("<!doctype html");

        int imageCount = 0;
        int missingAlt = 0;
        Matcher imgMatcher = IMG_PATTERN.matcher(source);
        while (imgMatcher.find()) {
            imageCount++;
            String attrs = imgMatcher.group(1);
            if (!ALT_ATTR_PATTERN.matcher(attrs).find()) {
                missingAlt++;
            }
        }

        int unlabeledInputs = 0;
        Matcher inputMatcher = INPUT_PATTERN.matcher(source);
        while (inputMatcher.find()) {
            String attrs = inputMatcher.group(2);
            if (HIDDEN_TYPE_PATTERN.matcher(attrs).find()) {
                continue;
            }
            boolean hasAria = LABEL_ATTR_PATTERN.matcher(attrs).find();
            boolean hasMatchingFor = false;
            Matcher idMatcher = ID_ATTR_PATTERN.matcher(attrs);
            if (idMatcher.find()) {
                String idVal = Pattern.quote(idMatcher.group(1));
                hasMatchingFor = Pattern.compile("<label\\b[^>]*\\bfor\\s*=\\s*['\"]" + idVal + "['\"]",
                        Pattern.CASE_INSENSITIVE).matcher(source).find();
            }
            if (!hasAria && !hasMatchingFor && !isEnclosedInLabelTag(lower, inputMatcher.start())) {
                unlabeledInputs++;
            }
        }

        List<String> a11yFindings = new ArrayList<>();
        int score = 100;
        if (!hasLang) {
            score -= 20;
            a11yFindings.add("Missing lang attribute on root <html> element (WCAG 3.1.1)");
        }
        if (!hasTitle) {
            score -= 20;
            a11yFindings.add("Missing or empty document <title> (WCAG 2.4.2)");
        }
        if (!hasH1) {
            score -= 10;
            a11yFindings.add("No primary <h1> heading landmark detected in DOM");
        }
        if (missingAlt > 0) {
            score -= Math.min(25, missingAlt * 10);
            a11yFindings.add(missingAlt + " <img> element(s) lack alt attributes (WCAG 1.1.1)");
        }
        if (unlabeledInputs > 0) {
            score -= Math.min(25, unlabeledInputs * 10);
            a11yFindings.add(unlabeledInputs + " form control(s) missing <label for> or ARIA label (WCAG 4.1.2)");
        }

        List<String> compatFindings = new ArrayList<>();
        if (!hasDoctype) {
            compatFindings.add("Missing <!DOCTYPE html> declaration (risk of browser quirks mode)");
        }
        if (!hasViewport) {
            compatFindings.add("Missing <meta name=\"viewport\"> tag for responsive mobile rendering");
        }
        if (extraCompatibilityFindings != null) {
            for (String extra : extraCompatibilityFindings) {
                if (extra != null && !extra.isBlank()) {
                    compatFindings.add(extra);
                }
            }
        }

        return new AccessibilityAuditResult(
                Math.max(0, score),
                hasLang,
                hasTitle,
                hasH1,
                hasViewport,
                hasDoctype,
                imageCount,
                missingAlt,
                unlabeledInputs,
                List.copyOf(a11yFindings),
                List.copyOf(compatFindings));
    }

    private static boolean isEnclosedInLabelTag(String lowerHtml, int elementIndex) {
        int lastOpen = lowerHtml.lastIndexOf("<label", elementIndex);
        if (lastOpen < 0) {
            return false;
        }
        int lastClose = lowerHtml.lastIndexOf("</label>", elementIndex);
        return lastClose < lastOpen;
    }

    private static boolean hasNonEmptyTitle(String source, String titleOverride) {
        if (titleOverride != null && !titleOverride.isBlank()) {
            return true;
        }
        Matcher matcher = TITLE_PATTERN.matcher(source);
        return matcher.find() && !matcher.group(1).trim().isEmpty();
    }
}
