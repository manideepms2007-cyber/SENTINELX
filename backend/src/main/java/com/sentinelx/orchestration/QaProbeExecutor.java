package com.sentinelx.orchestration;

import com.sentinelx.orchestration.dto.ExecutionJobDtos.JourneyStepPayload;
import com.sentinelx.qa.api.TargetScopeGuard;
import com.sentinelx.qa.regression.QaAssessmentCoordinator;
import com.sentinelx.qa.regression.QaCategoryRunSpec;
import com.sentinelx.qa.regression.QaCollectedArtifact;
import com.sentinelx.qa.regression.QaDefectFinding;
import com.sentinelx.qa.regression.QaExecutedCheck;
import com.sentinelx.qa.regression.QaSuiteReport;
import com.sentinelx.qa.regression.RegressionSuiteContext;
import com.sentinelx.qa.ui.UiDriverConfig;
import com.sentinelx.qa.ui.UiJourneyStep;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Backend Spring adapter that delegates scoped QA probe execution to qa-engine.
 */
@Component
public class QaProbeExecutor {

    private static final Pattern SAFE_PNG_NAME = Pattern.compile("^[A-Za-z0-9._-]+\\.png$");
    private static final Pattern SAFE_ZIP_NAME = Pattern.compile("^[A-Za-z0-9._-]+\\.zip$");

    private final Path screenshotRootDir;

    public QaProbeExecutor(
            @Value("${sentinelx.qa.screenshot-dir:reports/qa/screenshots}") String screenshotRootDir) {
        this.screenshotRootDir = Path.of(screenshotRootDir).toAbsolutePath().normalize();
    }

    public Path getScreenshotRootDir() {
        return screenshotRootDir;
    }

    /**
     * Executes all applicable QA checks against an already scope-authorized target via qa-engine.
     */
    public ProbeBatchOutcome executeProbes(
            String assessmentKey,
            String mode,
            String rawTargetUrl,
            Set<String> categories,
            long p95BudgetMs,
            boolean captureScreenshot,
            boolean enableBrowserCapture,
            String parentAssessmentKey) {
        return executeProbes(
                assessmentKey,
                mode,
                rawTargetUrl,
                categories,
                p95BudgetMs,
                captureScreenshot,
                enableBrowserCapture,
                parentAssessmentKey,
                false,
                false,
                Map.of());
    }

    /**
     * Executes extended multi-step QA checks against an already scope-authorized target via qa-engine.
     */
    public ProbeBatchOutcome executeProbes(
            String assessmentKey,
            String mode,
            String rawTargetUrl,
            Set<String> categories,
            long p95BudgetMs,
            boolean captureScreenshot,
            boolean enableBrowserCapture,
            String parentAssessmentKey,
            boolean captureTrace,
            boolean executeMultiStepJourney,
            Map<String, String> parentCheckStatuses) {
        return executeProbes(
                assessmentKey,
                mode,
                rawTargetUrl,
                categories,
                p95BudgetMs,
                captureScreenshot,
                enableBrowserCapture,
                parentAssessmentKey,
                captureTrace,
                executeMultiStepJourney,
                parentCheckStatuses,
                "PLAYWRIGHT",
                List.of(),
                null,
                false);
    }

    /**
     * Executes full multi-engine QA checks (Playwright, Selenium, OpenAPI schema & safe mutation tests).
     */
    public ProbeBatchOutcome executeProbes(
            String assessmentKey,
            String mode,
            String rawTargetUrl,
            Set<String> categories,
            long p95BudgetMs,
            boolean captureScreenshot,
            boolean enableBrowserCapture,
            String parentAssessmentKey,
            boolean captureTrace,
            boolean executeMultiStepJourney,
            Map<String, String> parentCheckStatuses,
            String uiEngine,
            List<JourneyStepPayload> journeySteps,
            String openApiSpecUrl,
            boolean runApiMutations) {
        String safeKey = normalizeAssessmentSegment(assessmentKey);
        Path assessmentShotDir = screenshotRootDir.resolve(safeKey).normalize();
        if (!assessmentShotDir.startsWith(screenshotRootDir)) {
            throw new IllegalArgumentException("Invalid assessment key for screenshot directory");
        }
        if (captureScreenshot || captureTrace) {
            try {
                Files.createDirectories(assessmentShotDir);
            } catch (IOException ignored) {
                // Best effort creation of evidence directory before UI execution.
            }
        }

        TargetScopeGuard scopeGuard = buildScopeGuard(rawTargetUrl);
        UiDriverConfig uiConfig = new UiDriverConfig(
                "chrome",
                true,
                rawTargetUrl,
                Duration.ofSeconds(8),
                enableBrowserCapture,
                captureTrace,
                executeMultiStepJourney);
        RegressionSuiteContext context = new RegressionSuiteContext(
                "REGRESSION_GATE",
                uiConfig,
                scopeGuard);
        QaAssessmentCoordinator coordinator = new QaAssessmentCoordinator(context);

        List<UiJourneyStep> mappedSteps = journeySteps == null
                ? List.of()
                : journeySteps.stream()
                        .map(s -> new UiJourneyStep(s.action(), s.selector(), s.value(), s.expectedText()))
                        .toList();

        List<String> requestedCategories = categories == null ? List.of() : new ArrayList<>(categories);
        QaCategoryRunSpec runSpec = new QaCategoryRunSpec(
                safeKey,
                rawTargetUrl,
                requestedCategories,
                assessmentShotDir,
                p95BudgetMs,
                mode,
                captureScreenshot,
                parentAssessmentKey)
                .withExecutionOptions(captureTrace, executeMultiStepJourney, parentCheckStatuses)
                .withAdvancedOptions(uiEngine, mappedSteps, openApiSpecUrl, runApiMutations);

        QaSuiteReport report = coordinator.execute(runSpec);
        List<ExecutedCheck> checks = report.checks().stream()
                .map(check -> mapCheck(check, assessmentShotDir))
                .toList();
        List<DetectedDefect> defects = report.defects().stream()
                .map(QaProbeExecutor::mapDefect)
                .toList();
        List<CollectedArtifact> artifacts = report.artifacts() == null
                ? List.of()
                : report.artifacts().stream()
                        .map(QaProbeExecutor::mapArtifact)
                        .toList();

        return new ProbeBatchOutcome(
                report.passedCount(),
                report.failedCount(),
                report.skippedCount(),
                report.totalDurationMs(),
                report.p95LatencyMs(),
                report.accessibilityScore(),
                checks,
                defects,
                artifacts,
                report.openApiMutationReportJson());
    }

    private static TargetScopeGuard buildScopeGuard(String rawTargetUrl) {
        if (rawTargetUrl == null || rawTargetUrl.isBlank()) {
            return TargetScopeGuard.localLabOnly();
        }
        try {
            return TargetScopeGuard.fromAuthorizedTargets(List.of(rawTargetUrl));
        } catch (IllegalArgumentException ex) {
            return TargetScopeGuard.localLabOnly();
        }
    }

    private static String normalizeAssessmentSegment(String assessmentKey) {
        if (assessmentKey == null || assessmentKey.isBlank()) {
            return "ASM-UNKNOWN";
        }
        return assessmentKey.trim().replaceAll("[^A-Za-z0-9_-]", "_");
    }

    private static ExecutedCheck mapCheck(QaExecutedCheck check, Path assessmentShotDir) {
        String screenshotFile = normalizeArtifactFileName(check.screenshotPath(), assessmentShotDir, SAFE_PNG_NAME);
        String traceFile = normalizeArtifactFileName(check.tracePath(), assessmentShotDir, SAFE_ZIP_NAME);
        return new ExecutedCheck(
                check.caseKey(),
                check.title(),
                check.suiteType(),
                check.priority(),
                check.status(),
                check.durationMs(),
                check.clientName(),
                check.failureReason(),
                screenshotFile,
                traceFile,
                check.failureCategory(),
                check.healedLocatorCount(),
                check.healingSummary(),
                check.domDigest());
    }

    private static DetectedDefect mapDefect(QaDefectFinding defect) {
        return new DetectedDefect(
                defect.title(),
                defect.description(),
                defect.severity(),
                defect.caseKey());
    }

    private static CollectedArtifact mapArtifact(QaCollectedArtifact art) {
        return new CollectedArtifact(
                art.artifactType(),
                art.fileName(),
                art.contentType(),
                art.localPath(),
                art.inlineContent());
    }

    private static String normalizeArtifactFileName(String rawPath, Path assessmentShotDir, Pattern allowedPattern) {
        if (rawPath == null || rawPath.isBlank()) {
            return null;
        }
        Path candidate = Path.of(rawPath);
        Path resolved = candidate.isAbsolute()
                ? candidate.normalize()
                : assessmentShotDir.resolve(candidate).normalize();
        if (!resolved.startsWith(assessmentShotDir) || !Files.isRegularFile(resolved)) {
            return null;
        }
        String fileName = resolved.getFileName().toString();
        return allowedPattern.matcher(fileName).matches() ? fileName : null;
    }

    public record ExecutedCheck(
            String caseKey,
            String title,
            String suiteType,
            String priority,
            String status,
            long durationMs,
            String browserOrClient,
            String failureReason,
            String screenshotFileName,
            String traceFileName,
            String failureCategory,
            int healedLocatorCount,
            String healingSummary,
            String domDigest) {

        public ExecutedCheck(
                String caseKey,
                String title,
                String suiteType,
                String priority,
                String status,
                long durationMs,
                String browserOrClient,
                String failureReason,
                String screenshotFileName,
                String traceFileName) {
            this(caseKey, title, suiteType, priority, status, durationMs, browserOrClient,
                    failureReason, screenshotFileName, traceFileName, null, 0, null, null);
        }

        public ExecutedCheck(
                String caseKey,
                String title,
                String suiteType,
                String priority,
                String status,
                long durationMs,
                String browserOrClient,
                String failureReason,
                String screenshotFileName) {
            this(caseKey, title, suiteType, priority, status, durationMs, browserOrClient,
                    failureReason, screenshotFileName, null, null, 0, null, null);
        }
    }

    public record DetectedDefect(
            String title,
            String description,
            String severity,
            String caseKey) {
    }

    public record CollectedArtifact(
            String artifactType,
            String fileName,
            String contentType,
            String localPath,
            String inlineContent) {
    }

    public record ProbeBatchOutcome(
            int passedCount,
            int failedCount,
            int skippedCount,
            long totalDurationMs,
            long p95LatencyMs,
            Integer accessibilityScore,
            List<ExecutedCheck> checks,
            List<DetectedDefect> defects,
            List<CollectedArtifact> artifacts,
            String openApiMutationReportJson) {

        public ProbeBatchOutcome(
                int passedCount,
                int failedCount,
                int skippedCount,
                long totalDurationMs,
                long p95LatencyMs,
                Integer accessibilityScore,
                List<ExecutedCheck> checks,
                List<DetectedDefect> defects) {
            this(passedCount, failedCount, skippedCount, totalDurationMs, p95LatencyMs,
                    accessibilityScore, checks, defects, List.of(), null);
        }
    }
}
