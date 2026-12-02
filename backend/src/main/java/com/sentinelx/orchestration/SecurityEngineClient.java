package com.sentinelx.orchestration;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sentinelx.common.ScopeViolationException;
import com.sentinelx.common.UpstreamServiceException;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * HTTP/1.1 client invoking the Python FastAPI Security Engine white-box scanning endpoints.
 */
@Component
public class SecurityEngineClient {

    private final String workerBaseUrl;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;
    private final Duration requestTimeout;

    public SecurityEngineClient(
            @Value("${sentinelx.security-engine.base-url:http://127.0.0.1:8000}") String workerBaseUrl,
            @Value("${sentinelx.security-engine.timeout-seconds:90}") long timeoutSeconds,
            ObjectMapper objectMapper) {
        this.workerBaseUrl = workerBaseUrl.endsWith("/")
                ? workerBaseUrl.substring(0, workerBaseUrl.length() - 1)
                : workerBaseUrl;
        this.objectMapper = objectMapper;
        this.requestTimeout = Duration.ofSeconds(Math.max(10L, timeoutSeconds));
        this.httpClient = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    /**
     * Dispatches a repository white-box SAST/SCA/Secret scan request to the Python FastAPI worker.
     */
    public WhiteBoxWorkerResponse executeWhiteBoxScan(
            String repositoryUrl,
            String projectKey,
            List<String> authorizedTargets,
            List<String> categories,
            List<String> scanners,
            String profile) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("repository_url", repositoryUrl);
        body.put("project_key", projectKey);
        body.put("authorized_targets", authorizedTargets);
        body.put("categories", categories == null ? List.of() : categories);
        if (scanners != null && !scanners.isEmpty()) {
            body.put("scanners", scanners);
        }
        body.put("profile", profile);

        String endpoint = workerBaseUrl + "/api/v1/scans/whitebox";
        try {
            String jsonBody = objectMapper.writeValueAsString(body);
            HttpRequest.Builder req = HttpRequest.newBuilder(URI.create(endpoint))
                    .timeout(requestTimeout)
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8));
            String corrId = MDC.get("correlationId");
            if (corrId != null && !corrId.isBlank()) {
                req.header("X-Correlation-ID", corrId);
            }

            HttpResponse<String> response = httpClient.send(
                    req.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            int code = response.statusCode();
            if (code == 403) {
                throw new ScopeViolationException(extractDetail(response.body(), "Scope check rejected scan"));
            }
            if (code == 400 || code == 422) {
                throw new IllegalArgumentException(extractDetail(response.body(), "Invalid white-box request"));
            }
            if (code < 200 || code >= 300) {
                throw new UpstreamServiceException(
                        "Python security engine returned HTTP " + code + ": " + extractDetail(response.body(), "Scan error"));
            }
            return objectMapper.readValue(response.body(), WhiteBoxWorkerResponse.class);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new UpstreamServiceException("Interrupted waiting for Python security engine", ex);
        } catch (IOException ex) {
            throw new UpstreamServiceException(
                    "Unable to reach Python security engine at " + endpoint + ": " + ex.getMessage(), ex);
        }
    }

    private String extractDetail(String body, String fallback) {
        if (body == null || body.isBlank()) {
            return fallback;
        }
        try {
            var node = objectMapper.readTree(body);
            if (node.hasNonNull("detail")) {
                return node.get("detail").asText();
            }
        } catch (IOException ignored) {
            // Fall through to truncated plain response text.
        }
        return body.length() <= 240 ? body : body.substring(0, 240);
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record WhiteBoxWorkerResponse(
            @JsonProperty("project_key") String projectKey,
            @JsonProperty("repository_url") String repositoryUrl,
            @JsonProperty("target_host") String targetHost,
            String profile,
            @JsonProperty("scanners_executed") List<String> scannersExecuted,
            @JsonProperty("total_findings") int totalFindings,
            @JsonProperty("total_dependencies") int totalDependencies,
            @JsonProperty("scanner_results") List<ScannerRunOutput> scannerResults) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ScannerRunOutput(
            String scanner,
            @JsonProperty("scan_type") String scanType,
            String mode,
            @JsonProperty("exit_code") int exitCode,
            @JsonProperty("duration_ms") long durationMs,
            @JsonProperty("files_scanned") int filesScanned,
            @JsonProperty("payload_sha256") String payloadSha256,
            @JsonProperty("raw_payload") Map<String, Object> rawPayload,
            List<WorkerFinding> findings,
            List<WorkerDependency> dependencies,
            String error) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record WorkerFinding(
            String scanner,
            @JsonProperty("scan_type") String scanType,
            @JsonProperty("rule_id") String ruleId,
            String title,
            String description,
            String severity,
            @JsonProperty("cvss_score") double cvssScore,
            @JsonProperty("cwe_id") String cweId,
            @JsonProperty("owasp_category") String owaspCategory,
            @JsonProperty("file_path") String filePath,
            @JsonProperty("line_number") Integer lineNumber,
            @JsonProperty("package_purl") String packagePurl,
            @JsonProperty("fixed_version") String fixedVersion,
            @JsonProperty("code_snippet") String codeSnippet,
            String remediation,
            String category,
            String fingerprint) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record WorkerDependency(
            String ecosystem,
            String name,
            String version,
            String purl,
            @JsonProperty("file_path") String filePath,
            @JsonProperty("line_number") Integer lineNumber) {
    }
}
