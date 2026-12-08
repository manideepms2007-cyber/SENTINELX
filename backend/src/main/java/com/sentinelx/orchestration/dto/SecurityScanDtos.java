package com.sentinelx.orchestration.dto;

import com.sentinelx.orchestration.dto.AssessmentDtos.AssessmentSummary;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Request and response DTOs for White-box SAST, SCA, and Secret scanning.
 */
public final class SecurityScanDtos {

    private SecurityScanDtos() {
    }

    public record ExecuteSecurityScanRequest(
            @Pattern(
                    regexp = "^(SAFE|STANDARD|PASSIVE)$",
                    message = "profile must be SAFE, STANDARD, or PASSIVE")
            String profile,
            List<String> scanners) {
    }

    public record ExecuteDastScanRequest(
            @Pattern(
                    regexp = "^(SAFE|STANDARD|PASSIVE)$",
                    message = "profile must be SAFE, STANDARD, or PASSIVE")
            String profile,
            List<String> scanners,
            List<String> apiEndpoints) {
    }

    public record UpdateVulnerabilityStatusRequest(
            @NotBlank
            @Pattern(
                    regexp = "^(OPEN|TRIAGED|IN_PROGRESS|RESOLVED|FALSE_POSITIVE|ACCEPTED_RISK)$",
                    message = "status must be OPEN, TRIAGED, IN_PROGRESS, RESOLVED, FALSE_POSITIVE, or ACCEPTED_RISK")
            String status,
            Boolean humanVerified) {
    }

    public record ScanSummary(
            Long id,
            String projectKey,
            Long assetId,
            String assetName,
            String assessmentKey,
            String scanType,
            String scannerName,
            String profile,
            String status,
            String rawEvidenceDocId,
            String triggeredByUsername,
            Instant startedAt,
            Instant completedAt,
            Instant createdAt) {
    }

    public record VulnerabilitySummary(
            Long id,
            String projectKey,
            Long assetId,
            Long scanId,
            String assessmentKey,
            String fingerprint,
            String scannerName,
            String ruleId,
            String title,
            String description,
            String cweId,
            String owaspCategory,
            String severity,
            BigDecimal cvssScore,
            String status,
            String filePath,
            Integer lineNumber,
            String packagePurl,
            String fixedVersion,
            String codeSnippet,
            String endpointUrl,
            String httpMethod,
            String evidence,
            String remediation,
            boolean humanVerified,
            Instant detectedAt,
            Instant updatedAt,
            String reachabilityStatus,
            BigDecimal epssScore,
            boolean inCisaKev,
            BigDecimal aspmRiskScore,
            String aspmPriorityTier) {

        public VulnerabilitySummary(
                Long id,
                String projectKey,
                Long assetId,
                Long scanId,
                String assessmentKey,
                String fingerprint,
                String scannerName,
                String ruleId,
                String title,
                String description,
                String cweId,
                String owaspCategory,
                String severity,
                BigDecimal cvssScore,
                String status,
                String filePath,
                Integer lineNumber,
                String packagePurl,
                String fixedVersion,
                String codeSnippet,
                String endpointUrl,
                String httpMethod,
                String evidence,
                String remediation,
                boolean humanVerified,
                Instant detectedAt,
                Instant updatedAt) {
            this(id, projectKey, assetId, scanId, assessmentKey, fingerprint, scannerName, ruleId,
                    title, description, cweId, owaspCategory, severity, cvssScore, status,
                    filePath, lineNumber, packagePurl, fixedVersion, codeSnippet, endpointUrl,
                    httpMethod, evidence, remediation, humanVerified, detectedAt, updatedAt,
                    null, null, false, null, null);
        }
    }

    public record SecurityScanResultResponse(
            AssessmentSummary assessment,
            List<ScanSummary> scans,
            List<VulnerabilitySummary> vulnerabilities,
            long sastCount,
            long scaCount,
            long secretsCount,
            long dastCount,
            long apiSecurityCount,
            int totalDependencies) {
    }

    public record ScannerRawEvidenceResponse(
            Long scanId,
            String scannerName,
            String schemaVersion,
            String payloadSha256,
            Instant collectedAt,
            Map<String, Object> rawPayload) {
    }
}
