package com.sentinelx.orchestration;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sentinelx.common.ScopeViolationException;
import com.sentinelx.common.UpstreamServiceException;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiChatResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiFixCodeResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiGenerateTestsResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiOptimizeCodeResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiProvidersCatalogResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiRootCauseResponse;
import com.sentinelx.orchestration.dto.AiAssistantDtos.AiThreatResponse;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * HTTP/1.1 client invoking the Python FastAPI Security Engine white-box scanning endpoints.
 */
@Component
public class SecurityEngineClient {

    private final String workerBaseUrl;
    private final String workerSharedToken;
    private final String zapBaseUrl;
    private final ObjectMapper objectMapper;
    private final int requestTimeoutMillis;

    public SecurityEngineClient(
            String workerBaseUrl,
            long timeoutSeconds,
            ObjectMapper objectMapper) {
        this(workerBaseUrl, timeoutSeconds, "sentinelx-local-worker-dev-token", "", objectMapper);
    }

    @Autowired
    public SecurityEngineClient(
            @Value("${sentinelx.security-engine.base-url:http://127.0.0.1:8000}") String workerBaseUrl,
            @Value("${sentinelx.security-engine.timeout-seconds:90}") long timeoutSeconds,
            @Value("${sentinelx.security-engine.shared-token:sentinelx-local-worker-dev-token}") String workerSharedToken,
            @Value("${sentinelx.security-engine.zap-base-url:}") String zapBaseUrl,
            ObjectMapper objectMapper) {
        this.workerBaseUrl = workerBaseUrl.endsWith("/")
                ? workerBaseUrl.substring(0, workerBaseUrl.length() - 1)
                : workerBaseUrl;
        this.workerSharedToken = workerSharedToken == null ? "" : workerSharedToken.trim();
        this.zapBaseUrl = zapBaseUrl == null ? "" : zapBaseUrl.trim();
        this.objectMapper = objectMapper;
        this.requestTimeoutMillis = (int) Math.min(Integer.MAX_VALUE, Math.max(10L, timeoutSeconds) * 1000L);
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
        return postWorker("/api/v1/scans/whitebox", body, WhiteBoxWorkerResponse.class,
                "Invalid white-box request");
    }

    /**
     * Dispatches an authorized black-box DAST and API Security scan request to the Python worker.
     */
    public BlackBoxWorkerResponse executeBlackBoxScan(
            String targetUrl,
            String projectKey,
            List<String> authorizedTargets,
            List<String> categories,
            List<String> scanners,
            String profile,
            List<String> apiEndpoints) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("target_url", targetUrl);
        body.put("project_key", projectKey);
        body.put("authorized_targets", authorizedTargets);
        body.put("categories", categories == null ? List.of() : categories);
        if (scanners != null && !scanners.isEmpty()) {
            body.put("scanners", scanners);
        }
        if (apiEndpoints != null && !apiEndpoints.isEmpty()) {
            body.put("api_endpoints", apiEndpoints);
        }
        if (!zapBaseUrl.isBlank()) {
            body.put("zap_base_url", zapBaseUrl);
        }
        body.put("profile", profile);
        return postWorker("/api/v1/scans/blackbox", body, BlackBoxWorkerResponse.class,
                "Invalid black-box DAST request");
    }

    public AiThreatResponse analyzeThreats(Map<String, Object> payload) {
        return postWorker("/api/v1/ai/threats", payload, AiThreatResponse.class,
                "Invalid AI threat analysis request");
    }

    public AiFixCodeResponse fixCode(Map<String, Object> payload) {
        return postWorker("/api/v1/ai/fix-code", payload, AiFixCodeResponse.class,
                "Invalid AI code-fix request");
    }

    public AiOptimizeCodeResponse optimizeCode(Map<String, Object> payload) {
        return postWorker("/api/v1/ai/optimize-code", payload, AiOptimizeCodeResponse.class,
                "Invalid AI code-optimizer request");
    }

    public AiChatResponse chatCopilot(Map<String, Object> payload) {
        return postWorker("/api/v1/ai/chat", payload, AiChatResponse.class,
                "Invalid AI copilot chat request");
    }

    public AiProvidersCatalogResponse getAiProviders() {
        return getWorker("/api/v1/ai/providers", AiProvidersCatalogResponse.class);
    }

    public AiRootCauseResponse analyzeRootCause(Map<String, Object> payload) {
        return postWorker("/api/v1/ai/root-cause", payload, AiRootCauseResponse.class,
                "Invalid AI root-cause analysis request");
    }

    public AiGenerateTestsResponse generateTests(Map<String, Object> payload) {
        return postWorker("/api/v1/ai/generate-tests", payload, AiGenerateTestsResponse.class,
                "Invalid AI test generation request");
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> correlateAspm(Map<String, Object> payload) {
        return postWorker("/api/v1/aspm/correlate", payload, Map.class,
                "Invalid ASPM correlation request");
    }

    public TargetDiscoveryResponse discoverTarget(
            String targetUrl,
            List<String> authorizedTargets,
            boolean hasRepositoryUrl) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("target_url", targetUrl);
        body.put("authorized_targets", authorizedTargets);
        body.put("has_repository_url", hasRepositoryUrl);
        return postWorker("/api/v1/discover/target", body, TargetDiscoveryResponse.class,
                "Invalid target auto-discovery request");
    }

    public SandboxPolicyResponse getSandboxPolicy() {
        return getWorker("/api/v1/sandbox/policy", SandboxPolicyResponse.class);
    }

    public WorkerEnginesResponse getWorkerEngines() {
        return getWorker("/api/v1/engines", WorkerEnginesResponse.class);
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> executeSandboxProbe(
            boolean requireDocker,
            String taskKind,
            String targetUrl,
            List<String> authorizedTargets,
            int timeoutSeconds) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("task_kind", taskKind == null || taskKind.isBlank() ? "SANDBOX_SELF_CHECK" : taskKind);
        body.put("target_url", targetUrl);
        body.put("authorized_targets", authorizedTargets == null ? List.of() : authorizedTargets);
        body.put("network_enabled", targetUrl != null && !targetUrl.isBlank());
        body.put("timeout_s", Math.max(10, Math.min(timeoutSeconds, 180)));
        body.put("require_docker", requireDocker);
        return postWorker("/api/v1/sandbox/execute", body, Map.class, "Invalid sandbox probe request");
    }

    private <T> T getWorker(String path, Class<T> responseType) {
        String endpoint = workerBaseUrl + path;
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) URI.create(endpoint).toURL().openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(requestTimeoutMillis);
            conn.setInstanceFollowRedirects(false);
            conn.setRequestProperty("Accept", "application/json");
            conn.setRequestProperty("Connection", "close");
            if (!workerSharedToken.isBlank()) {
                conn.setRequestProperty("X-SentinelX-Worker-Token", workerSharedToken);
            }
            int code = conn.getResponseCode();
            InputStream stream = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
            String responseBody = stream == null
                    ? ""
                    : new String(stream.readAllBytes(), StandardCharsets.UTF_8);
            if (code < 200 || code >= 300) {
                throw new UpstreamServiceException(
                        "Python security engine returned HTTP " + code + ": "
                                + extractDetail(responseBody, "Worker GET error"));
            }
            return objectMapper.readValue(responseBody, responseType);
        } catch (IOException ex) {
            String detail = ex.getMessage() != null && !ex.getMessage().isBlank()
                    ? ex.getMessage()
                    : ex.getClass().getSimpleName();
            throw new UpstreamServiceException(
                    "Unable to reach Python security engine at " + endpoint + ": " + detail, ex);
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    private <T> T postWorker(
            String path,
            Map<String, Object> body,
            Class<T> responseType,
            String validationFallback) {
        String endpoint = workerBaseUrl + path;
        HttpURLConnection conn = null;
        try {
            byte[] payloadBytes = objectMapper.writeValueAsString(body).getBytes(StandardCharsets.UTF_8);
            conn = (HttpURLConnection) URI.create(endpoint).toURL().openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(requestTimeoutMillis);
            conn.setInstanceFollowRedirects(false);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            conn.setRequestProperty("Accept", "application/json");
            conn.setRequestProperty("Connection", "close");
            if (!workerSharedToken.isBlank()) {
                conn.setRequestProperty("X-SentinelX-Worker-Token", workerSharedToken);
            }
            String corrId = MDC.get("correlationId");
            if (corrId != null && !corrId.isBlank()) {
                conn.setRequestProperty("X-Correlation-ID", corrId);
            }

            try (OutputStream out = conn.getOutputStream()) {
                out.write(payloadBytes);
            }

            int code = conn.getResponseCode();
            InputStream stream = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
            String responseBody = stream == null
                    ? ""
                    : new String(stream.readAllBytes(), StandardCharsets.UTF_8);

            if (code == 403) {
                throw new ScopeViolationException(extractDetail(responseBody, "Scope check rejected scan"));
            }
            if (code == 400 || code == 422) {
                throw new IllegalArgumentException(extractDetail(responseBody, validationFallback));
            }
            if (code < 200 || code >= 300) {
                throw new UpstreamServiceException(
                        "Python security engine returned HTTP " + code + ": "
                                + extractDetail(responseBody, "Scan error"));
            }
            return objectMapper.readValue(responseBody, responseType);
        } catch (IOException ex) {
            String detail = ex.getMessage() != null && !ex.getMessage().isBlank()
                    ? ex.getMessage()
                    : ex.getClass().getSimpleName();
            throw new UpstreamServiceException(
                    "Unable to reach Python security engine at " + endpoint + ": " + detail, ex);
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    private String extractDetail(String body, String fallback) {
        if (body == null || body.isBlank()) {
            return fallback;
        }
        try {
            var node = objectMapper.readTree(body);
            if (node.hasNonNull("detail")) {
                var detailNode = node.get("detail");
                String text = detailNode.isTextual() ? detailNode.asText() : detailNode.toString();
                if (text != null && !text.isBlank()) {
                    return text;
                }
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
    public record BlackBoxWorkerResponse(
            @JsonProperty("project_key") String projectKey,
            @JsonProperty("target_url") String targetUrl,
            @JsonProperty("target_host") String targetHost,
            String profile,
            @JsonProperty("scanners_executed") List<String> scannersExecuted,
            @JsonProperty("total_findings") int totalFindings,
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
            String error,
            @JsonProperty("fallback_used") Boolean fallbackUsed,
            @JsonProperty("fallback_reason") String fallbackReason,
            @JsonProperty("advisory_db_version") String advisoryDbVersion,
            @JsonProperty("advisory_db_updated_at") String advisoryDbUpdatedAt) {

        public ScannerRunOutput(
                String scanner,
                String scanType,
                String mode,
                int exitCode,
                long durationMs,
                int filesScanned,
                String payloadSha256,
                Map<String, Object> rawPayload,
                List<WorkerFinding> findings,
                List<WorkerDependency> dependencies,
                String error) {
            this(scanner, scanType, mode, exitCode, durationMs, filesScanned, payloadSha256,
                    rawPayload, findings, dependencies, error, Boolean.FALSE, null, null, null);
        }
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
            @JsonProperty("endpoint_url") String endpointUrl,
            @JsonProperty("http_method") String httpMethod,
            String evidence,
            String remediation,
            String category,
            String fingerprint,
            @JsonProperty("reachability_status") String reachabilityStatus,
            @JsonProperty("epss_score") Double epssScore,
            @JsonProperty("in_cisa_kev") Boolean inCisaKev,
            @JsonProperty("aspm_risk_score") Double aspmRiskScore,
            @JsonProperty("aspm_priority_tier") String aspmPriorityTier) {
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

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record TargetDiscoveryResponse(
            @JsonProperty("target_url") String targetUrl,
            boolean reachable,
            @JsonProperty("http_status") int httpStatus,
            @JsonProperty("page_title") String pageTitle,
            @JsonProperty("detected_stack") List<String> detectedStack,
            @JsonProperty("discovered_routes") List<String> discoveredRoutes,
            @JsonProperty("api_endpoints") List<String> apiEndpoints,
            List<Map<String, Object>> forms,
            @JsonProperty("auth_detected") boolean authDetected,
            @JsonProperty("auth_signals") List<String> authSignals,
            @JsonProperty("recommended_mode") String recommendedMode,
            @JsonProperty("recommended_categories") List<String> recommendedCategories,
            List<String> limitations) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record WorkerEnginesResponse(
            String worker,
            String version,
            List<WorkerEngineDescriptor> engines) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record WorkerEngineDescriptor(
            String id,
            String status,
            @JsonProperty("support_tier") String supportTier,
            List<String> capabilities,
            Map<String, Object> details) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record SandboxPolicyResponse(
            @JsonProperty("default_whitebox") Map<String, Object> defaultWhitebox,
            @JsonProperty("default_blackbox") Map<String, Object> defaultBlackbox,
            @JsonProperty("docker_daemon_available") Boolean dockerDaemonAvailable,
            @JsonProperty("qa_runner_image_present") Boolean qaRunnerImagePresent,
            @JsonProperty("security_worker_image_present") Boolean securityWorkerImagePresent,
            @JsonProperty("effective_sandbox_ready") Boolean effectiveSandboxReady,
            List<String> dockerfiles,
            List<String> enforcement) {

        public SandboxPolicyResponse(
                Map<String, Object> defaultWhitebox,
                Map<String, Object> defaultBlackbox,
                List<String> dockerfiles,
                List<String> enforcement) {
            this(defaultWhitebox, defaultBlackbox, null, null, null, null, dockerfiles, enforcement);
        }
    }
}
