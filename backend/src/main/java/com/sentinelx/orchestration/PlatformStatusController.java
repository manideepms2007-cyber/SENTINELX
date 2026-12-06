package com.sentinelx.orchestration;

import com.sentinelx.authentication.RoleType;
import com.sentinelx.common.ApiResponse;
import com.sentinelx.common.UpstreamServiceException;
import java.util.Arrays;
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
        return ApiResponse.ok(List.of(
                new ModuleDescriptor(
                        "control-plane", "Spring Boot Control Plane", "Backend", "Java 21", "ACTIVE", "GA"),
                new ModuleDescriptor(
                        "qa-engine",
                        "QA Automation Framework",
                        "Quality",
                        "Java 21 / Playwright Tracing, Selenium WebDriver & OpenAPI Contract",
                        "ACTIVE",
                        "GA"),
                new ModuleDescriptor(
                        "security-engine", "Vulnerability, SAST/SCA & DAST Engine",
                        "Cybersecurity",
                        "Python 3.12 / FastAPI (Container Sandbox, Target Auto-Discovery, OWASP ZAP, Semgrep, Trivy, Gitleaks)",
                        "ACTIVE", "GA"),
                new ModuleDescriptor(
                        "ai-engine",
                        "AI Threat Intelligence, Copilot, Auto-Fix & Optimizer Engine",
                        "AI/ML",
                        "Python 3.12 (Threat Correlation, Chatbot, AST Code Fix, Complexity Optimizer)",
                        "ACTIVE",
                        "GA"),
                new ModuleDescriptor(
                        "forensics-engine", "Digital Forensics & Custody", "Forensics", "Python 3.12",
                        "INITIALIZED", "PREVIEW")));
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
        if (client != null) {
            try {
                return ApiResponse.ok(client.getSandboxPolicy());
            } catch (UpstreamServiceException ignored) {
                // Return baseline control-plane policy envelope when worker is starting up.
            }
        }
        return ApiResponse.ok(new SecurityEngineClient.SandboxPolicyResponse(
                Map.of(
                        "user", "10001:10001",
                        "network_mode", "none",
                        "read_only_root", true,
                        "mount_docker_socket", false,
                        "pids_limit", 128,
                        "memory", "512m",
                        "cpus", "1.0"),
                Map.of(
                        "user", "10001:10001",
                        "network_mode", "sentinelx-lab-net",
                        "read_only_root", true,
                        "mount_docker_socket", false,
                        "pids_limit", 128,
                        "memory", "512m",
                        "cpus", "1.0"),
                List.of(
                        "infrastructure/docker/security-worker.Dockerfile",
                        "infrastructure/docker/backend.Dockerfile",
                        "infrastructure/docker/frontend.Dockerfile"),
                List.of(
                        "NON_ROOT_UID_10001",
                        "CAP_DROP_ALL",
                        "NO_NEW_PRIVILEGES",
                        "READ_ONLY_ROOT",
                        "NO_DOCKER_SOCKET",
                        "WHITEBOX_NETWORK_NONE")));
    }
}

