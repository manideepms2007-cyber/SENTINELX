package com.sentinelx;

import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasSize;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sentinelx.apigateway.CorrelationIdFilter;
import com.sentinelx.persistence.graph.AssetGraphService;
import com.sentinelx.persistence.mongo.ScanMetadataMongoRepository;
import com.sentinelx.persistence.mongo.ScannerOutputMongoRepository;
import com.sentinelx.persistence.redis.RedisStateService;
import com.sentinelx.persistence.repository.AssessmentRepository;
import com.sentinelx.persistence.repository.AuditLogRepository;
import com.sentinelx.persistence.repository.OrganizationRepository;
import com.sentinelx.persistence.repository.ProjectRepository;
import com.sentinelx.persistence.repository.RefreshTokenRepository;
import com.sentinelx.persistence.repository.ScanRepository;
import com.sentinelx.persistence.repository.UserRepository;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * End-to-end Phase 5 verification covering White-box SAST/SCA/Gitleaks dispatch,
 * PostgreSQL V5 vulnerability persistence & deduplication, MongoDB evidence storage,
 * Neo4j dependency linking, triage status updates, and cross-tenant isolation.
 */
@SpringBootTest
@EnabledIfEnvironmentVariable(named = "SENTINELX_DB_INTEGRATION", matches = "true")
class Phase5WhiteBoxScanIntegrationTest {

    private static HttpServer mockWorkerServer;
    private static final AtomicReference<String> LAST_CORR_ID = new AtomicReference<>();
    private static final AtomicReference<String> LAST_VERIFY_TOKEN = new AtomicReference<>();

    @DynamicPropertySource
    static void registerWorkerProperties(DynamicPropertyRegistry registry) throws IOException {
        mockWorkerServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockWorkerServer.setExecutor(Executors.newSingleThreadExecutor());
        mockWorkerServer.start();
        registry.add(
                "sentinelx.security-engine.base-url",
                () -> "http://127.0.0.1:" + mockWorkerServer.getAddress().getPort());
    }

    @AfterAll
    static void shutdownMockWorker() {
        if (mockWorkerServer != null) {
            mockWorkerServer.stop(0);
        }
    }

    @Autowired private WebApplicationContext webApplicationContext;
    @Autowired private CorrelationIdFilter correlationIdFilter;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private UserRepository userRepository;
    @Autowired private OrganizationRepository organizationRepository;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private AssessmentRepository assessmentRepository;
    @Autowired private ScanRepository scanRepository;
    @Autowired private RefreshTokenRepository refreshTokenRepository;
    @Autowired private AuditLogRepository auditLogRepository;
    @Autowired private ScannerOutputMongoRepository mongoOutputRepo;
    @Autowired private ScanMetadataMongoRepository mongoMetaRepo;
    @Autowired private RedisStateService redisStateService;
    @Autowired private AssetGraphService assetGraphService;

    private MockMvc mockMvc;

    @BeforeEach
    void setupMockMvcAndWorkerHandler() {
        this.mockMvc = MockMvcBuilders.webAppContextSetup(webApplicationContext)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .addFilters(correlationIdFilter)
                .build();

        try {
            mockWorkerServer.removeContext("/sentinelx/sample-vuln-app/.sentinelx-verify");
        } catch (IllegalArgumentException ignored) {
            // Context not yet registered.
        }
        try {
            mockWorkerServer.removeContext("/api/v1/scans/whitebox");
        } catch (IllegalArgumentException ignored) {
            // Context not yet registered on first test invocation.
        }
        mockWorkerServer.createContext("/sentinelx/sample-vuln-app/.sentinelx-verify", exchange -> {
            String proofToken = LAST_VERIFY_TOKEN.get();
            byte[] bytes = (proofToken == null ? "" : proofToken).getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "text/plain");
            exchange.sendResponseHeaders(proofToken == null ? 404 : 200, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        });
        mockWorkerServer.createContext("/api/v1/scans/whitebox", exchange -> {
            LAST_CORR_ID.set(exchange.getRequestHeaders().getFirst("X-Correlation-ID"));
            String payloadJson = """
                    {
                      "project_key": "WB5",
                      "repository_url": "https://github.com/sentinelx/sample-vuln-app",
                      "target_host": "github.com",
                      "profile": "SAFE",
                      "scanners_executed": ["SEMGREP", "TRIVY", "GITLEAKS"],
                      "total_findings": 3,
                      "total_dependencies": 2,
                      "scanner_results": [
                        {
                          "scanner": "SEMGREP",
                          "scan_type": "SAST",
                          "mode": "BUILTIN_AST_SAST",
                          "exit_code": 0,
                          "duration_ms": 18,
                          "files_scanned": 4,
                          "payload_sha256": "%s",
                          "raw_payload": {"mode": "BUILTIN_AST_SAST", "findings_count": 1},
                          "dependencies": [],
                          "findings": [
                            {
                              "scanner": "SEMGREP",
                              "scan_type": "SAST",
                              "rule_id": "python.lang.security.audit.formatted-sql-query",
                              "title": "Potentially injectable dynamic SQL query string",
                              "description": "SQL query constructed with string formatting",
                              "severity": "CRITICAL",
                              "cvss_score": 9.1,
                              "cwe_id": "CWE-89",
                              "owasp_category": "A03:2021-Injection",
                              "file_path": "src/app.py",
                              "line_number": 12,
                              "code_snippet": "cursor.execute(f'SELECT * FROM users WHERE u={user}')",
                              "remediation": "Use bound parameterized queries",
                              "fingerprint": "semgrep:fp5-sqli-001"
                            }
                          ]
                        },
                        {
                          "scanner": "TRIVY",
                          "scan_type": "SCA",
                          "mode": "BUILTIN_MANIFEST_SCA",
                          "exit_code": 0,
                          "duration_ms": 12,
                          "files_scanned": 2,
                          "payload_sha256": "%s",
                          "raw_payload": {"mode": "BUILTIN_MANIFEST_SCA", "findings_count": 1},
                          "dependencies": [
                            {"ecosystem": "npm", "name": "lodash", "version": "4.17.15", "purl": "pkg:npm/lodash@4.17.15"}
                          ],
                          "findings": [
                            {
                              "scanner": "TRIVY",
                              "scan_type": "SCA",
                              "rule_id": "CVE-2021-23337",
                              "title": "CVE-2021-23337: lodash@4.17.15 (< 4.17.21)",
                              "description": "Command injection in lodash.template",
                              "severity": "HIGH",
                              "cvss_score": 7.2,
                              "cwe_id": "CWE-94",
                              "owasp_category": "A06:2021-Vulnerable and Outdated Components",
                              "file_path": "package.json",
                              "line_number": 4,
                              "package_purl": "pkg:npm/lodash@4.17.15",
                              "fixed_version": "4.17.21",
                              "remediation": "Upgrade lodash to >= 4.17.21",
                              "fingerprint": "trivy:fp5-lodash-001"
                            }
                          ]
                        },
                        {
                          "scanner": "GITLEAKS",
                          "scan_type": "SAST",
                          "mode": "BUILTIN_SECRET_SCANNER",
                          "exit_code": 0,
                          "duration_ms": 9,
                          "files_scanned": 4,
                          "payload_sha256": "%s",
                          "raw_payload": {"mode": "BUILTIN_SECRET_SCANNER", "findings_count": 1},
                          "dependencies": [],
                          "findings": [
                            {
                              "scanner": "GITLEAKS",
                              "scan_type": "SAST",
                              "rule_id": "gitleaks.aws-access-token",
                              "title": "Exposed AWS Access Key ID",
                              "description": "Detected redacted credential (AKIA****3322) in config.py",
                              "severity": "CRITICAL",
                              "cvss_score": 9.1,
                              "cwe_id": "CWE-798",
                              "owasp_category": "A07:2021-Identification and Authentication Failures",
                              "file_path": "config.py",
                              "line_number": 1,
                              "code_snippet": "REDACTED_MATCH=AKIA****3322",
                              "remediation": "Rotate key and store in secret manager",
                              "fingerprint": "gitleaks:fp5-aws-001"
                            }
                          ]
                        }
                      ]
                    }
                    """.formatted("a".repeat(64), "b".repeat(64), "c".repeat(64));

            byte[] outBytes = payloadJson.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, outBytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(outBytes);
            }
        });
    }

    @Test
    void executesWhiteBoxScansPersistsMongoEvidenceDeduplicatesVulnsAndEnforcesTenants() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8).toLowerCase();
        String ownerUser = "wbowner_" + suffix;
        String otherUser = "wbother_" + suffix;
        String password = "S3ntinelX!Phase5";
        String projectKey = "WB5_" + suffix.toUpperCase();
        List<String> createdUsers = new ArrayList<>();
        List<String> createdAssessments = new ArrayList<>();
        List<Long> createdScanIds = new ArrayList<>();

        try {
            createdUsers.add(ownerUser);
            MvcResult ownerReg = mockMvc.perform(post("/api/v1/auth/register")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "username", ownerUser,
                                    "email", ownerUser + "@sentinelx.local",
                                    "fullName", "Phase5 Owner",
                                    "password", password))))
                    .andExpect(status().isCreated())
                    .andReturn();
            String ownerToken = readData(ownerReg).get("accessToken").asText();

            createdUsers.add(otherUser);
            MvcResult otherReg = mockMvc.perform(post("/api/v1/auth/register")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "username", otherUser,
                                    "email", otherUser + "@sentinelx.local",
                                    "fullName", "Phase5 Intruder",
                                    "password", password))))
                    .andExpect(status().isCreated())
                    .andReturn();
            String otherToken = readData(otherReg).get("accessToken").asText();

            mockMvc.perform(post("/api/v1/projects")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "projectKey", projectKey,
                                    "name", "Phase 5 Repo Project",
                                    "environment", "LAB"))))
                    .andExpect(status().isCreated());

            mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assets")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "name", "Unsafe Metadata Repo",
                                    "assetType", "REPOSITORY",
                                    "baseUrlOrHost", "https://github.com/sentinelx/safe-host",
                                    "repositoryUrl", "http://169.254.169.254/secret.git",
                                    "criticality", "HIGH"))))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("SCOPE_VIOLATION"));

            String repoUrl = "http://127.0.0.1:" + mockWorkerServer.getAddress().getPort()
                    + "/sentinelx/sample-vuln-app";
            MvcResult assetRes = mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assets")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "name", "Sample Vuln Repo",
                                    "assetType", "REPOSITORY",
                                    "baseUrlOrHost", repoUrl,
                                    "repositoryUrl", repoUrl,
                                    "verificationMethod", "GITHUB_APP",
                                    "criticality", "HIGH"))))
                    .andExpect(status().isCreated())
                    .andReturn();
            long assetId = readData(assetRes).get("id").asLong();

            MvcResult chalRes = mockMvc.perform(
                            post("/api/v1/projects/" + projectKey + "/assets/" + assetId + "/verification-challenge")
                                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content("{\"verificationMethod\":\"GITHUB_APP\"}"))
                    .andExpect(status().isOk())
                    .andReturn();
            String token = readData(chalRes).get("verificationToken").asText();
            LAST_VERIFY_TOKEN.set(token);

            mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assets/" + assetId + "/verify")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of("verificationToken", token))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.authorized").value(true));

            MvcResult asmRes = mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assessments")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "assetId", assetId,
                                    "mode", "WHITE_BOX",
                                    "fullAssessment", true))))
                    .andExpect(status().isCreated())
                    .andReturn();
            String assessmentKey = readData(asmRes).get("assessmentKey").asText();
            createdAssessments.add(assessmentKey);

            // Cross-tenant security check before scan
            mockMvc.perform(post("/api/v1/assessments/" + assessmentKey + "/execute-security")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + otherToken))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

            // Execute Phase 5 white-box scan with explicit correlation ID
            MvcResult scanExecRes = mockMvc.perform(
                            post("/api/v1/assessments/" + assessmentKey + "/execute-security")
                                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                                    .header("X-Correlation-ID", "phase5-corr-" + suffix)
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content("{\"profile\":\"SAFE\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.assessment.status").value("COMPLETED"))
                    .andExpect(jsonPath("$.data.sastCount").value(1))
                    .andExpect(jsonPath("$.data.scaCount").value(1))
                    .andExpect(jsonPath("$.data.secretsCount").value(1))
                    .andExpect(jsonPath("$.data.scans", hasSize(3)))
                    .andExpect(jsonPath("$.data.vulnerabilities", hasSize(3)))
                    .andExpect(jsonPath("$.data.scans[*].scannerName", hasItem("GITLEAKS")))
                    .andReturn();
            assertEquals("phase5-corr-" + suffix, LAST_CORR_ID.get());

            JsonNode scanData = readData(scanExecRes);
            long firstScanId = scanData.get("scans").get(0).get("id").asLong();
            long firstVulnId = scanData.get("vulnerabilities").get(0).get("id").asLong();
            for (JsonNode s : scanData.get("scans")) {
                createdScanIds.add(s.get("id").asLong());
                assertNotNull(s.get("rawEvidenceDocId").asText());
            }

            // MongoDB raw evidence endpoint works for owner & denies cross-tenant
            mockMvc.perform(get("/api/v1/scans/" + firstScanId + "/raw-evidence")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.payloadSha256").isNotEmpty());

            mockMvc.perform(get("/api/v1/scans/" + firstScanId + "/raw-evidence")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + otherToken))
                    .andExpect(status().isForbidden());

            // Verify Neo4j graph sync linked vulnerability fingerprints
            List<String> graphFps = assetGraphService.findVulnerabilityFingerprintsForProject(projectKey);
            assertTrue(graphFps.contains("semgrep:fp5-sqli-001"));
            assertTrue(graphFps.contains("trivy:fp5-lodash-001"));

            // Re-run via retest -> deduplicates on uq_vulnerabilities_asset_fingerprint (still 3 vulns!)
            MvcResult retestRes = mockMvc.perform(post("/api/v1/assessments/" + assessmentKey + "/retest")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken))
                    .andExpect(status().isCreated())
                    .andReturn();
            String retestKey = readData(retestRes).get("assessmentKey").asText();
            createdAssessments.add(retestKey);

            MvcResult retestExec = mockMvc.perform(post("/api/v1/assessments/" + retestKey + "/execute-security")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken))
                    .andExpect(status().isOk())
                    .andReturn();
            for (JsonNode s : readData(retestExec).get("scans")) {
                createdScanIds.add(s.get("id").asLong());
            }

            mockMvc.perform(get("/api/v1/projects/" + projectKey + "/vulnerabilities")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data", hasSize(3)));

            // Update vulnerability triage status -> TRIAGED -> RESOLVED
            mockMvc.perform(patch("/api/v1/projects/" + projectKey + "/vulnerabilities/" + firstVulnId + "/status")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"status\":\"RESOLVED\",\"humanVerified\":true}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.status").value("RESOLVED"))
                    .andExpect(jsonPath("$.data.humanVerified").value(true));
        } finally {
            for (Long sid : createdScanIds) {
                cleanupQuietly(() -> redisStateService.deleteKey("sentinelx:scan:state:" + sid));
                cleanupQuietly(() -> {
                    scanRepository.findById(sid).ifPresent(scan -> {
                        mongoOutputRepo.findByScanIdAndScanner(sid, scan.getScannerName())
                                .ifPresent(mongoOutputRepo::delete);
                    });
                    mongoMetaRepo.findByScanId(sid).ifPresent(mongoMetaRepo::delete);
                });
            }
            for (String key : createdAssessments) {
                cleanupQuietly(() -> redisStateService.deleteKey("sentinelx:assessment:state:" + key));
                cleanupQuietly(() -> assessmentRepository.findByAssessmentKey(key)
                        .ifPresent(a -> assessmentRepository.deleteById(a.getId())));
            }
            cleanupQuietly(() -> redisStateService.evictAllowlist(projectKey));
            cleanupQuietly(() -> assetGraphService.deleteProjectSubgraph(projectKey));
            cleanupQuietly(() -> projectRepository.findByProjectKey(projectKey)
                    .ifPresent(p -> projectRepository.deleteById(p.getId())));
            cleanupQuietly(() -> {
                var logs = auditLogRepository.findAll().stream()
                        .filter(log -> createdUsers.contains(log.getActorUsername()))
                        .toList();
                auditLogRepository.deleteAll(logs);
            });
            for (String username : createdUsers) {
                cleanupQuietly(() -> userRepository.findByUsername(username).ifPresent(user -> {
                    organizationRepository.deleteAll(organizationRepository.findByOwnerId(user.getId()));
                    refreshTokenRepository.deleteAll(
                            refreshTokenRepository.findByUserIdAndRevokedAtIsNull(user.getId()));
                    userRepository.deleteById(user.getId());
                }));
            }
        }
    }

    private JsonNode readData(MvcResult result) throws Exception {
        return objectMapper.readTree(result.getResponse().getContentAsString()).get("data");
    }

    private static void cleanupQuietly(Runnable action) {
        try {
            action.run();
        } catch (RuntimeException ignored) {
            // Preserve assertion errors during test cleanup.
        }
    }
}
