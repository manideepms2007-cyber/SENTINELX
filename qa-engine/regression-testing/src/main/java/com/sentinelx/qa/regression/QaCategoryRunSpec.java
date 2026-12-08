package com.sentinelx.qa.regression;

import com.sentinelx.qa.ui.UiJourneyStep;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

/**
 * Parameters for executing an automated QA assessment sweep across UI, API, and quality probes.
 */
public record QaCategoryRunSpec(
        String assessmentKey,
        String targetUrl,
        List<String> categories,
        Path screenshotDirectory,
        long p95LatencyBudgetMs,
        String mode,
        boolean captureScreenshot,
        String parentAssessmentKey,
        boolean captureTrace,
        boolean executeMultiStepJourney,
        Map<String, String> parentCheckStatuses,
        String uiEngine,
        List<UiJourneyStep> customJourneySteps,
        String openApiSpecUrl,
        boolean runApiMutations) {

    public QaCategoryRunSpec(
            String assessmentKey,
            String targetUrl,
            List<String> categories,
            Path screenshotDirectory,
            long p95LatencyBudgetMs,
            String mode,
            boolean captureScreenshot,
            String parentAssessmentKey,
            boolean captureTrace,
            boolean executeMultiStepJourney,
            Map<String, String> parentCheckStatuses) {
        this(assessmentKey, targetUrl, categories, screenshotDirectory, p95LatencyBudgetMs,
                mode, captureScreenshot, parentAssessmentKey, captureTrace, executeMultiStepJourney,
                parentCheckStatuses, "PLAYWRIGHT", List.of(), null, false);
    }

    public QaCategoryRunSpec(
            String assessmentKey,
            String targetUrl,
            List<String> categories,
            Path screenshotDirectory,
            long p95LatencyBudgetMs) {
        this(assessmentKey, targetUrl, categories, screenshotDirectory, p95LatencyBudgetMs,
                "FULL", true, null, false, false, Map.of(), "PLAYWRIGHT", List.of(), null, false);
    }

    public QaCategoryRunSpec(
            String assessmentKey,
            String targetUrl,
            List<String> categories,
            Path screenshotDirectory,
            long p95LatencyBudgetMs,
            String mode,
            boolean captureScreenshot,
            String parentAssessmentKey) {
        this(assessmentKey, targetUrl, categories, screenshotDirectory, p95LatencyBudgetMs,
                mode, captureScreenshot, parentAssessmentKey, false, false, Map.of(),
                "PLAYWRIGHT", List.of(), null, false);
    }

    public QaCategoryRunSpec withExecutionOptions(
            boolean traceEnabled,
            boolean multiStepEnabled,
            Map<String, String> baselineStatuses) {
        return new QaCategoryRunSpec(
                assessmentKey,
                targetUrl,
                categories,
                screenshotDirectory,
                p95LatencyBudgetMs,
                mode,
                captureScreenshot,
                parentAssessmentKey,
                traceEnabled,
                multiStepEnabled,
                baselineStatuses == null ? Map.of() : Map.copyOf(baselineStatuses),
                uiEngine,
                customJourneySteps,
                openApiSpecUrl,
                runApiMutations);
    }

    public QaCategoryRunSpec withAdvancedOptions(
            String selectedUiEngine,
            List<UiJourneyStep> journeySteps,
            String specUrlOrJson,
            boolean apiMutations) {
        return new QaCategoryRunSpec(
                assessmentKey,
                targetUrl,
                categories,
                screenshotDirectory,
                p95LatencyBudgetMs,
                mode,
                captureScreenshot,
                parentAssessmentKey,
                captureTrace,
                executeMultiStepJourney,
                parentCheckStatuses,
                selectedUiEngine == null || selectedUiEngine.isBlank() ? "PLAYWRIGHT" : selectedUiEngine,
                journeySteps == null ? List.of() : List.copyOf(journeySteps),
                specUrlOrJson,
                apiMutations);
    }
}
