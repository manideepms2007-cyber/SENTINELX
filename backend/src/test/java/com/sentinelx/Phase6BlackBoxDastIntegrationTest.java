package com.sentinelx;

import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasSize;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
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
 * End-to-end Phase 6 verification covering Black-Box OWASP ZAP & API Security DAST dispatch,
 * Flyway V6 DAST metadata persistence, MongoDB evidence storage, Neo4j graph linking,
 * out-of-scope endpoint blocking, and cross-tenant isolation.
 */
@SpringBootTest
@EnabledIfEnvironmentVariable(named = "SENTINELX_DB_INTEGRATION", matches = "true")
class Phase6BlackBoxDastIntegrationTest {

    private static HttpServer mockWorkerServer;
    private static final AtomicReference<String> LAST_CORR_ID = new AtomicReference<>();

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
            mockWorkerServer.removeContext("/api/v1/scans/blackbox");
        } catch (IllegalArgumentException ignored) {
            // Context not yet registered on first invocation.
        }
        mockWorkerServer.createContext("/api/v1/scans/blackbox", exchange -> {
            LAST_CORR_ID.set(exchange.getRequestHeaders().getFirst("X-Correlation-ID"));
            String payloadJson = """
                    {
                      "project_key": "BB6",
                      "target_url": "http://localhost:3001",
                      "target_host": "localhost",
                      "profile": "SAFE",
                      "scanners_executed": ["OWASP_ZAP", "API_SECURITY"],
                      "total_findings": 2,
                      "scanner_results": [
                        {
                          "scanner": "OWASP_ZAP",
                          "scan_type": "VULNERABILITY",
                          "mode": "BUILTIN_HTTP_DAST",
                          "exit_code": 0,
                          "duration_ms": 21,
                          "files_scanned": 2,
                          "payload_sha256": "%s",
                          "raw_payload": {"mode": "BUILTIN_HTTP_DAST", "findings_count": 1},
                          "dependencies": [],
                          "findings": [
                            {
                              "scanner": "OWASP_ZAP",
                              "scan_type": "VULNERABILITY",
                              "rule_id": "zap.http.missing-csp",
                              "title": "Missing Content-Security-Policy (CSP) header",
                              "description": "Response omitted CSP security header",
                              "severity": "MEDIUM",
                              "cvss_score": 5.3,
                              "cwe_id": "CWE-693",
                              "owasp_category": "A05:2021-Security Misconfiguration",
                              "endpoint_url": "http://localhost:3001",
                              "http_method": "GET",
                              "evidence": "HTTP 200 missing header: content-security-policy",
                              "remediation": "Set a strict Content-Security-Policy header.",
                              "fingerprint": "owasp_zap:fp6-csp-001"
                            }
                          ]
                        },
                        {
                          "scanner": "API_SECURITY",
                          "scan_type": "API_SECURITY",
                          "mode": "BUILTIN_API_SECURITY",
                          "exit_code": 0,
                          "duration_ms": 17,
                          "files_scanned": 3,
                          "payload_sha256": "%s",
                          "raw_payload": {"mode": "BUILTIN_API_SECURITY", "findings_count": 1},
                          "dependencies": [],
                          "findings": [
                            {
                              "scanner": "API_SECURITY",
                              "scan_type": "API_SECURITY",
                              "rule_id": "api.bola.unauthenticated-object-access",
                              "title": "BOLA / IDOR: Object endpoint exposes sensitive fields anonymously",
                              "description": "GET /api/users/1 leaked email field without auth",
                              "severity": "HIGH",
                              "cvss_score": 7.8,
                              "cwe_id": "CWE-639",
                              "owasp_category": "API1:2023-Broken Object Level Authorization",
                              "endpoint_url": "http://localhost:3001/api/users/1",
                              "http_method": "GET",
                              "evidence": "HTTP 200 JSON email field exposed",
                              "remediation": "Enforce server-side object authorization.",
                              "fingerprint": "api_security:fp6-bola-001"
                            }
                          ]
                        }
                      ]
                    }
                    """.formatted("e".repeat(64), "f".repeat(64));

            byte[] outBytes = payloadJson.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, outBytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(outBytes);
            }
        });
    }

    @Test
    void executesBlackBoxDastPersistsV6MetadataMongoEvidenceAndEnforcesScope() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8).toLowerCase();
        String ownerUser = "dastowner_" + suffix;
        String otherUser = "dastother_" + suffix;
        String password = "S3ntinelX!Phase6";
        String projectKey = "BB6_" + suffix.toUpperCase();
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
                                    "fullName", "Phase6 Owner",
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
                                    "fullName", "Phase6 Intruder",
                                    "password", password))))
                    .andExpect(status().isCreated())
                    .andReturn();
            String otherToken = readData(otherReg).get("accessToken").asText();

            mockMvc.perform(post("/api/v1/projects")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "projectKey", projectKey,
                                    "name", "Phase 6 DAST Project",
                                    "environment", "LAB"))))
                    .andExpect(status().isCreated());

            MvcResult assetRes = mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assets")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "name", "Localhost Web API Target",
                                    "assetType", "WEB_APP",
                                    "baseUrlOrHost", "http://localhost:3001",
                                    "verificationMethod", "LOCAL_LAB",
                                    "criticality", "HIGH"))))
                    .andExpect(status().isCreated())
                    .andReturn();
            long assetId = readData(assetRes).get("id").asLong();

            MvcResult chalRes = mockMvc.perform(
                            post("/api/v1/projects/" + projectKey + "/assets/" + assetId + "/verification-challenge")
                                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content("{\"verificationMethod\":\"LOCAL_LAB\"}"))
                    .andExpect(status().isOk())
                    .andReturn();
            String token = readData(chalRes).get("verificationToken").asText();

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
                                    "mode", "BLACK_BOX",
                                    "fullAssessment", true))))
                    .andExpect(status().isCreated())
                    .andReturn();
            String assessmentKey = readData(asmRes).get("assessmentKey").asText();
            createdAssessments.add(assessmentKey);

            // Cross-tenant isolation check
            mockMvc.perform(post("/api/v1/assessments/" + assessmentKey + "/execute-dast")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + otherToken))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

            // Fail-closed SSRF check on out-of-scope apiEndpoints
            mockMvc.perform(post("/api/v1/assessments/" + assessmentKey + "/execute-dast")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"apiEndpoints\":[\"http://169.254.169.254/latest/meta-data\"]}"))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("SCOPE_VIOLATION"));

            // Execute Phase 6 DAST + API Security scan with correlation header
            MvcResult scanExecRes = mockMvc.perform(
                            post("/api/v1/assessments/" + assessmentKey + "/execute-dast")
                                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                                    .header("X-Correlation-ID", "phase6-corr-" + suffix)
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content("{\"profile\":\"SAFE\",\"apiEndpoints\":[\"/api/users/1\"]}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.assessment.status").value("COMPLETED"))
                    .andExpect(jsonPath("$.data.dastCount").value(1))
                    .andExpect(jsonPath("$.data.apiSecurityCount").value(1))
                    .andExpect(jsonPath("$.data.scans", hasSize(2)))
                    .andExpect(jsonPath("$.data.vulnerabilities", hasSize(2)))
                    .andExpect(jsonPath("$.data.scans[*].scannerName", hasItem("API_SECURITY")))
                    .andExpect(jsonPath("$.data.vulnerabilities[*].endpointUrl",
                            hasItem("http://localhost:3001/api/users/1")))
                    .andReturn();
            assertEquals("phase6-corr-" + suffix, LAST_CORR_ID.get());

            JsonNode scanData = readData(scanExecRes);
            long firstScanId = scanData.get("scans").get(0).get("id").asLong();
            for (JsonNode s : scanData.get("scans")) {
                createdScanIds.add(s.get("id").asLong());
                assertNotNull(s.get("rawEvidenceDocId").asText());
            }

            // MongoDB raw evidence check
            mockMvc.perform(get("/api/v1/scans/" + firstScanId + "/raw-evidence")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.payloadSha256").isNotEmpty());

            // Verify Neo4j graph sync linked DAST + API fingerprints
            List<String> graphFps = assetGraphService.findVulnerabilityFingerprintsForProject(projectKey);
            assertTrue(graphFps.contains("owasp_zap:fp6-csp-001"));
            assertTrue(graphFps.contains("api_security:fp6-bola-001"));

            // Verify getAssessmentSecurityResults reconstructs persisted DAST/API counts cleanly
            mockMvc.perform(get("/api/v1/assessments/" + assessmentKey + "/security-results")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.dastCount").value(1))
                    .andExpect(jsonPath("$.data.apiSecurityCount").value(1));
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
