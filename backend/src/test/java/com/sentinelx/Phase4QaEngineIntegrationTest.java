package com.sentinelx;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasItem;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sentinelx.persistence.graph.AssetGraphService;
import com.sentinelx.persistence.redis.RedisStateService;
import com.sentinelx.persistence.repository.AssessmentRepository;
import com.sentinelx.persistence.repository.AuditLogRepository;
import com.sentinelx.persistence.repository.OrganizationRepository;
import com.sentinelx.persistence.repository.ProjectRepository;
import com.sentinelx.persistence.repository.RefreshTokenRepository;
import com.sentinelx.persistence.repository.UserRepository;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * End-to-end Phase 4 verification against live PostgreSQL, Redis, and Neo4j covering
 * QA automation execution, test_cases/test_executions/bug_reports persistence, screenshot streaming,
 * defect triage, and strict cross-tenant isolation.
 */
@SpringBootTest
@EnabledIfEnvironmentVariable(named = "SENTINELX_DB_INTEGRATION", matches = "true")
class Phase4QaEngineIntegrationTest {

    @Autowired private WebApplicationContext webApplicationContext;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private UserRepository userRepository;
    @Autowired private OrganizationRepository organizationRepository;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private AssessmentRepository assessmentRepository;
    @Autowired private RefreshTokenRepository refreshTokenRepository;
    @Autowired private AuditLogRepository auditLogRepository;
    @Autowired private RedisStateService redisStateService;
    @Autowired private AssetGraphService assetGraphService;

    private MockMvc mockMvc;

    @BeforeEach
    void setupMockMvc() {
        this.mockMvc = MockMvcBuilders.webAppContextSetup(webApplicationContext)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
    }

    @Test
    void executesScopedQaProbesPersistsBugsAndEnforcesTenantBoundaries() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8).toLowerCase();
        String ownerUser = "qaowner_" + suffix;
        String otherUser = "qaother_" + suffix;
        String password = "S3ntinelX!QaPhase4";
        String projectKey = "QA4_" + suffix.toUpperCase();
        List<String> createdUsers = new ArrayList<>();
        List<String> createdAssessments = new ArrayList<>();

        HttpServer targetServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        targetServer.createContext("/", exchange -> {
            exchange.getRequestBody().readAllBytes();
            String flawedHtml = "<html><head><title></title></head>"
                    + "<body><img src='/a.png' /><input type='text' /></body></html>";
            byte[] bytes = flawedHtml.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "text/html; charset=utf-8");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        });
        targetServer.setExecutor(Executors.newCachedThreadPool());
        targetServer.start();
        String targetUrl = "http://127.0.0.1:" + targetServer.getAddress().getPort() + "/";

        try {
            MvcResult regOwner = mockMvc.perform(post("/api/v1/auth/register")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "username", ownerUser,
                                    "email", ownerUser + "@sentinelx.local",
                                    "password", password,
                                    "fullName", "QA Owner"))))
                    .andExpect(status().isCreated())
                    .andReturn();
            createdUsers.add(ownerUser);
            String ownerToken = readData(regOwner).get("accessToken").asText();

            MvcResult regOther = mockMvc.perform(post("/api/v1/auth/register")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "username", otherUser,
                                    "email", otherUser + "@sentinelx.local",
                                    "password", password,
                                    "fullName", "Other Tenant"))))
                    .andExpect(status().isCreated())
                    .andReturn();
            createdUsers.add(otherUser);
            String otherToken = readData(regOther).get("accessToken").asText();

            MvcResult orgRes = mockMvc.perform(get("/api/v1/orgs")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken))
                    .andExpect(status().isOk())
                    .andReturn();
            String orgSlug = readData(orgRes).get(0).get("slug").asText();

            mockMvc.perform(post("/api/v1/orgs/" + orgSlug + "/projects")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "projectKey", projectKey,
                                    "name", "SentinelX QA Phase 4",
                                    "environment", "LAB"))))
                    .andExpect(status().isCreated());

            MvcResult assetRes = mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assets")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "name", "Local QA Harness",
                                    "assetType", "WEB_APP",
                                    "baseUrlOrHost", targetUrl,
                                    "criticality", "HIGH"))))
                    .andExpect(status().isCreated())
                    .andReturn();
            long assetId = readData(assetRes).get("id").asLong();

            MvcResult chgRes = mockMvc.perform(post("/api/v1/projects/"
                            + projectKey + "/assets/" + assetId + "/verification-challenge")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"verificationMethod\":\"LOCAL_LAB\"}"))
                    .andExpect(status().isOk())
                    .andReturn();
            String verifyToken = readData(chgRes).get("verificationToken").asText();

            mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assets/" + assetId + "/verify")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of("verificationToken", verifyToken))))
                    .andExpect(status().isOk());

            MvcResult assessRes = mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assessments")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "assetId", assetId,
                                    "mode", "FULL",
                                    "fullAssessment", true))))
                    .andExpect(status().isCreated())
                    .andReturn();
            String assessmentKey = readData(assessRes).get("assessmentKey").asText();
            createdAssessments.add(assessmentKey);

            // Cross-tenant caller is blocked from executing or reading QA results/bugs
            mockMvc.perform(post("/api/v1/assessments/" + assessmentKey + "/execute-qa")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + otherToken))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

            mockMvc.perform(get("/api/v1/projects/" + projectKey + "/bugs")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + otherToken))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

            // Owner executes Phase 4 QA Engine -> COMPLETED + persisted executions, PNG screenshot, and defects
            MvcResult execRes = mockMvc.perform(post("/api/v1/assessments/" + assessmentKey + "/execute-qa")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"p95BudgetMs\":2000,\"captureScreenshot\":true,\"enableBrowserCapture\":false}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.assessment.status").value("COMPLETED"))
                    .andExpect(jsonPath("$.data.executions.length()").value(greaterThanOrEqualTo(6)))
                    .andExpect(jsonPath("$.data.bugs.length()").value(greaterThanOrEqualTo(2)))
                    .andExpect(jsonPath("$.data.executions[*].caseKey", hasItem("QA-UI-01")))
                    .andExpect(jsonPath("$.data.executions[*].caseKey", hasItem("QA-A11Y-01")))
                    .andReturn();

            JsonNode execData = readData(execRes);
            long bugId = execData.get("bugs").get(0).get("id").asLong();
            String shotName = assessmentKey + "-ui.png";

            // Authenticated PNG screenshot download works; cross-tenant blocked
            MvcResult pngRes = mockMvc.perform(get("/api/v1/assessments/" + assessmentKey + "/screenshots/" + shotName)
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken))
                    .andExpect(status().isOk())
                    .andExpect(content().contentType(MediaType.IMAGE_PNG))
                    .andReturn();
            assertTrue(pngRes.getResponse().getContentAsByteArray().length > 100);

            mockMvc.perform(get("/api/v1/assessments/" + assessmentKey + "/screenshots/" + shotName)
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + otherToken))
                    .andExpect(status().isForbidden());

            // Defect lifecycle status transition (OPEN -> IN_PROGRESS -> VERIFIED)
            mockMvc.perform(patch("/api/v1/projects/" + projectKey + "/bugs/" + bugId + "/status")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"status\":\"VERIFIED\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.status").value("VERIFIED"));

            mockMvc.perform(get("/api/v1/assessments/" + assessmentKey + "/qa-results")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.failedCount").value(greaterThanOrEqualTo(2)));
        } finally {
            targetServer.stop(0);
            for (String key : createdAssessments) {
                cleanupQuietly(() -> redisStateService.deleteKey("sentinelx:assessment:state:" + key));
                cleanupQuietly(() -> deleteScreenshotDirQuietly(Path.of("reports/qa/screenshots", key)));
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

    private static void deleteScreenshotDirQuietly(Path dir) {
        if (!Files.exists(dir)) {
            return;
        }
        try (var stream = Files.walk(dir)) {
            stream.sorted((a, b) -> b.compareTo(a)).forEach(p -> p.toFile().delete());
        } catch (IOException ignored) {
            // Best-effort cleanup of test artifacts.
        }
    }

    private static void cleanupQuietly(Runnable action) {
        try {
            action.run();
        } catch (RuntimeException ignored) {
            // Preserve test assertion failures.
        }
    }
}
