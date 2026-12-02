package com.sentinelx.orchestration;

import com.sentinelx.qa.api.TargetScopeGuard;
import com.sentinelx.qa.regression.QaAssessmentCoordinator;
import com.sentinelx.qa.regression.QaCategoryRunSpec;
import com.sentinelx.qa.regression.QaDefectFinding;
import com.sentinelx.qa.regression.QaExecutedCheck;
import com.sentinelx.qa.regression.QaSuiteReport;
import com.sentinelx.qa.regression.RegressionSuiteContext;
import com.sentinelx.qa.ui.UiDriverConfig;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Backend Spring adapter that delegates scoped Phase 4 probe execution to qa-engine.
 */
@Component
public class QaProbeExecutor {

    private static final Pattern SAFE_PNG_NAME = Pattern.compile("^[A-Za-z0-9._-]+\\.png$");

    private final Path screenshotRootDir;

    public QaProbeExecutor(
            @Value("${sentinelx.qa.screenshot-dir:reports/qa/screenshots}") String screenshotRootDir) {
        this.screenshotRootDir = Path.of(screenshotRootDir).toAbsolutePath().normalize();
    }

    public Path getScreenshotRootDir() {
        return screenshotRootDir;
    }

    /**
     * Executes all applicable Phase 4 checks against an already scope-authorized target via qa-engine.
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
        String safeKey = normalizeAssessmentSegment(assessmentKey);
        Path assessmentShotDir = screenshotRootDir.resolve(safeKey).normalize();
        if (!assessmentShotDir.startsWith(screenshotRootDir)) {
            throw new IllegalArgumentException("Invalid assessment key for screenshot directory");
        }
        if (captureScreenshot) {
            try {
                Files.createDirectories(assessmentShotDir);
            } catch (IOException ignored) {
                // Best effort creation of screenshot directory before UI execution.
            }
        }

        TargetScopeGuard scopeGuard = buildScopeGuard(rawTargetUrl);
        UiDriverConfig uiConfig = new UiDriverConfig(
                "chrome",
                true,
                rawTargetUrl,
                Duration.ofSeconds(8),
                enableBrowserCapture);
        RegressionSuiteContext context = new RegressionSuiteContext(
                "REGRESSION_GATE",
                uiConfig,
                scopeGuard);
        QaAssessmentCoordinator coordinator = new QaAssessmentCoordinator(context);

        List<String> requestedCategories = categories == null ? List.of() : new ArrayList<>(categories);
        QaCategoryRunSpec runSpec = new QaCategoryRunSpec(
                safeKey,
                rawTargetUrl,
                requestedCategories,
                assessmentShotDir,
                p95BudgetMs,
                mode,
                captureScreenshot,
                parentAssessmentKey);

        QaSuiteReport report = coordinator.execute(runSpec);
        List<ExecutedCheck> checks = report.checks().stream()
                .map(check -> mapCheck(check, assessmentShotDir))
                .toList();
        List<DetectedDefect> defects = report.defects().stream()
                .map(QaProbeExecutor::mapDefect)
                .toList();

        return new ProbeBatchOutcome(
                report.passedCount(),
                report.failedCount(),
                report.skippedCount(),
                report.totalDurationMs(),
                report.p95LatencyMs(),
                report.accessibilityScore(),
                checks,
                defects);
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
        String screenshotFile = normalizeScreenshotFileName(check.screenshotPath(), assessmentShotDir);
        return new ExecutedCheck(
                check.caseKey(),
                check.title(),
                check.suiteType(),
                check.priority(),
                check.status(),
                check.durationMs(),
                check.clientName(),
                check.failureReason(),
                screenshotFile);
    }

    private static DetectedDefect mapDefect(QaDefectFinding defect) {
        return new DetectedDefect(
                defect.title(),
                defect.description(),
                defect.severity(),
                defect.caseKey());
    }

    private static String normalizeScreenshotFileName(String rawScreenshotPath, Path assessmentShotDir) {
        if (rawScreenshotPath == null || rawScreenshotPath.isBlank()) {
            return null;
        }
        Path candidate = Path.of(rawScreenshotPath);
        Path resolved = candidate.isAbsolute()
                ? candidate.normalize()
                : assessmentShotDir.resolve(candidate).normalize();
        if (!resolved.startsWith(assessmentShotDir) || !Files.isRegularFile(resolved)) {
            return null;
        }
        String fileName = resolved.getFileName().toString();
        return SAFE_PNG_NAME.matcher(fileName).matches() ? fileName : null;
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
            String screenshotFileName) {
    }

    public record DetectedDefect(
            String title,
            String description,
            String severity,
            String caseKey) {
    }

    public record ProbeBatchOutcome(
            int passedCount,
            int failedCount,
            int skippedCount,
            long totalDurationMs,
            long p95LatencyMs,
            int accessibilityScore,
            List<ExecutedCheck> checks,
            List<DetectedDefect> defects) {
    }
}
