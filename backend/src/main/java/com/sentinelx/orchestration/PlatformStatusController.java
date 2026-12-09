package com.sentinelx.orchestration;

import com.sentinelx.authentication.RoleType;
import com.sentinelx.common.ApiResponse;
import com.sentinelx.common.UpstreamServiceException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Exposes platform runtime status, registered architecture modules, and RBAC definitions.
 */
@RestController
@RequestMapping("/api/v1/system")
public class PlatformStatusController {

    private final String version;
    private final String architecture;
    private final String platformMode;
    private final boolean strictAllowlist;
    private final ObjectProvider<SecurityEngineClient> securityEngineClientProvider;

    public PlatformStatusController(
            String version,
            String architecture,
            String platformMode,
            boolean strictAllowlist) {
        this.version = version;
        this.architecture = architecture;
        this.platformMode = platformMode;
        this.strictAllowlist = strictAllowlist;
        this.securityEngineClientProvider = null;
    }

    @Autowired
    public PlatformStatusController(
            @Value("${sentinelx.platform.version:0.1.0-SNAPSHOT}") String version,
            @Value("${sentinelx.platform.architecture:modular-monolith}") String architecture,
            @Value("${sentinelx.platform.mode:ENTERPRISE_MULTI_TENANT}") String platformMode,
            @Value("${sentinelx.security.strict-allowlist:true}") boolean strictAllowlist,
            ObjectProvider<SecurityEngineClient> securityEngineClientProvider) {
        this.version = version;
        this.architecture = architecture;
        this.platformMode = platformMode;
        this.strictAllowlist = strictAllowlist;
        this.securityEngineClientProvider = securityEngineClientProvider;
    }

    @GetMapping("/status")
    public ApiResponse<Map<String, Object>> getSystemStatus() {
        return ApiResponse.ok(Map.of(
                "platform", "SENTINELX",
                "version", version,
                "architecture", architecture,
                "platformMode", platformMode,
                "strictAllowlistEnabled", strictAllowlist,
                "javaVersion", System.getProperty("java.version")));
    }

    @GetMapping("/modules")
    public ApiResponse<List<ModuleDescriptor>> getRegisteredModules() {
        SecurityEngineClient client = securityEngineClientProvider != null
                ? securityEngineClientProvider.getIfAvailable()
                : null;
        Map<String, SecurityEngineClient.WorkerEngineDescriptor> workerById = new LinkedHashMap<>();
        String workerError = null;
        if (client != null) {
            try {
                SecurityEngineClient.WorkerEnginesResponse workerRes = client.getWorkerEngines();
                if (workerRes != null && workerRes.engines() != null) {
                    for (SecurityEngineClient.WorkerEngineDescriptor eng : workerRes.engines()) {
                        if (eng.id() != null) {
                            workerById.put(eng.id(), eng);
                        }
                    }
                }
            } catch (UpstreamServiceException ex) {
                workerError = ex.getMessage();
            }
        }

        SecurityEngineClient.WorkerEngineDescriptor secEngine = workerById.get("vulnerability-scanner");
        SecurityEngineClient.WorkerEngineDescriptor apiEngine = workerById.get("api-security");
        SecurityEngineClient.WorkerEngineDescriptor aiEngine = workerById.get("ai-engine");
        SecurityEngineClient.WorkerEngineDescriptor forensicsEngine = workerById.get("forensics-engine");

        String workerUnavailableReason = client == null
                ? "Python worker client not wired"
                : (workerError != null ? "Worker unreachable: " + workerError : "Engine status not reported by worker");

        return ApiResponse.ok(List.of(
                new ModuleDescriptor(
                        "control-plane", "Spring Boot Control Plane", "Backend", "Java 21", "ACTIVE", "GA"),
                new ModuleDescriptor(
                        "qa-engine",
                        "QA Automation Framework",
                        "Quality",
                        "Java 21 / Playwright, Selenium WebDriver & OpenAPI Contract",
                        "ACTIVE",
                        "GA"),
                new ModuleDescriptor(
                        "security-engine",
                        "Vulnerability, SAST/SCA & DAST Engine",
                        "Cybersecurity",
                        secEngine != null && secEngine.capabilities() != null
                                ? "Python 3.12 / " + String.join(", ", secEngine.capabilities())
                                : workerUnavailableReason,
                        secEngine != null ? secEngine.status() : (apiEngine != null ? apiEngine.status() : "UNAVAILABLE"),
                        secEngine != null && secEngine.supportTier() != null ? secEngine.supportTier() : "UNAVAILABLE"),
                new ModuleDescriptor(
                        "ai-engine",
                        "AI Threat Intelligence, Copilot, Auto-Fix & Optimizer Engine",
                        "AI/ML",
                        aiEngine != null && aiEngine.capabilities() != null
                                ? "Python 3.12 / " + String.join(", ", aiEngine.capabilities())
                                : workerUnavailableReason,
                        aiEngine != null ? aiEngine.status() : "UNAVAILABLE",
                        aiEngine != null && aiEngine.supportTier() != null ? aiEngine.supportTier() : "UNAVAILABLE"),
                new ModuleDescriptor(
                        "forensics-engine",
                        "Digital Forensics & Custody",
                        "Forensics",
                        forensicsEngine != null && forensicsEngine.capabilities() != null
                                ? "Python 3.12 / " + String.join(", ", forensicsEngine.capabilities())
                                : workerUnavailableReason,
                        forensicsEngine != null ? forensicsEngine.status() : "UNAVAILABLE",
                        forensicsEngine != null && forensicsEngine.supportTier() != null
                                ? forensicsEngine.supportTier()
                                : "UNAVAILABLE")));
    }

    @GetMapping("/roles")
    public ApiResponse<List<Map<String, String>>> getRoleCatalog() {
        List<Map<String, String>> roles = Arrays.stream(RoleType.values())
                .map(role -> Map.of("role", role.name(), "description", role.getDescription()))
                .toList();
        return ApiResponse.ok(roles);
    }

    @GetMapping("/sandbox-policy")
    public ApiResponse<SecurityEngineClient.SandboxPolicyResponse> getSandboxPolicy() {
        SecurityEngineClient client = securityEngineClientProvider != null
                ? securityEngineClientProvider.getIfAvailable()
                : null;
        if (client == null) {
            throw new UpstreamServiceException(
                    "Python security engine client is unavailable to evaluate container sandbox status");
        }
        return ApiResponse.ok(client.getSandboxPolicy());
    }
}

