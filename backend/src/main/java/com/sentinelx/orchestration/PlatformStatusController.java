package com.sentinelx.orchestration;

import com.sentinelx.authentication.RoleType;
import com.sentinelx.common.ApiResponse;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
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
    private final String currentPhase;
    private final boolean strictAllowlist;

    public PlatformStatusController(
            @Value("${sentinelx.platform.version:0.1.0-SNAPSHOT}") String version,
            @Value("${sentinelx.platform.architecture:modular-monolith}") String architecture,
            @Value("${sentinelx.platform.current-phase:PHASE_1_INITIALIZATION}") String currentPhase,
            @Value("${sentinelx.security.strict-allowlist:true}") boolean strictAllowlist) {
        this.version = version;
        this.architecture = architecture;
        this.currentPhase = currentPhase;
        this.strictAllowlist = strictAllowlist;
    }

    @GetMapping("/status")
    public ApiResponse<Map<String, Object>> getSystemStatus() {
        return ApiResponse.ok(Map.of(
                "platform", "SENTINELX",
                "version", version,
                "architecture", architecture,
                "currentPhase", currentPhase,
                "strictAllowlistEnabled", strictAllowlist,
                "javaVersion", System.getProperty("java.version")));
    }

    @GetMapping("/modules")
    public ApiResponse<List<ModuleDescriptor>> getRegisteredModules() {
        return ApiResponse.ok(List.of(
                new ModuleDescriptor(
                        "control-plane", "Spring Boot Control Plane", "Backend", "Java 21", "ACTIVE", 1),
                new ModuleDescriptor(
                        "qa-engine", "QA Automation Framework", "Quality", "Java 21 / Playwright", "ACTIVE", 4),
                new ModuleDescriptor(
                        "security-engine", "Vulnerability, SAST/SCA & DAST Engine",
                        "Cybersecurity",
                        "Python 3.12 / FastAPI (OWASP ZAP, API Security, Semgrep, Trivy, Gitleaks)",
                        "ACTIVE", 6),
                new ModuleDescriptor(
                        "ai-engine",
                        "AI Threat Intelligence, Copilot, Auto-Fix & Optimizer Engine",
                        "AI/ML",
                        "Python 3.12 (Threat Correlation, Chatbot, AST Code Fix, Complexity Optimizer)",
                        "ACTIVE",
                        8),
                new ModuleDescriptor(
                        "forensics-engine", "Digital Forensics & Custody", "Forensics", "Python 3.12", "INITIALIZED", 9)));
    }

    @GetMapping("/roles")
    public ApiResponse<List<Map<String, String>>> getRoleCatalog() {
        List<Map<String, String>> roles = Arrays.stream(RoleType.values())
                .map(role -> Map.of("role", role.name(), "description", role.getDescription()))
                .toList();
        return ApiResponse.ok(roles);
    }
}

