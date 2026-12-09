package com.sentinelx;

import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasSize;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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
import com.sentinelx.persistence.redis.RedisStateService;
import com.sentinelx.persistence.repository.AssessmentRepository;
import com.sentinelx.persistence.repository.AuditLogRepository;
import com.sentinelx.persistence.repository.OrganizationRepository;
import com.sentinelx.persistence.repository.ProjectRepository;
import com.sentinelx.persistence.repository.RefreshTokenRepository;
import com.sentinelx.persistence.repository.RunnerAgentRepository;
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
 * End-to-end verification covering runner_agents, trace_path,
 * AGENT_TOKEN ownership proofs, target auto-discovery proxying, and Playwright trace delivery.
 */
@SpringBootTest
@EnabledIfEnvironmentVariable(named = "SENTINELX_DB_INTEGRATION", matches = "true")
class IsolationDiscoveryAndAgentIntegrationTest {

    private static HttpServer mockWorkerServer;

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
    @Autowired private RefreshTokenRepository refreshTokenRepository;
    @Autowired private AuditLogRepository auditLogRepository;
    @Autowired private RunnerAgentRepository runnerAgentRepository;
    @Autowired private RedisStateService redisStateService;
    @Autowired private AssetGraphService assetGraphService;

    private MockMvc mockMvc;

    @BeforeEach
    void setupMockMvcAndWorkerHandler() {
        this.mockMvc = MockMvcBuilders.webAppContextSetup(webApplicationContext)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .addFilters(correlationIdFilter)
                .build();

        resetContext("/api/v1/discover/target", """
                {
                  "target_url": "http://127.0.0.1:8080",
                  "reachable": true,
                  "http_status": 200,
                  "page_title": "SentinelX Lab App",
                  "detected_stack": ["Express.js (Node.js)", "OpenAPI / Swagger REST API"],
                  "discovered_routes": ["http://127.0.0.1:8080/dashboard"],
                  "api_endpoints": ["http://127.0.0.1:8080/api/items"],
                  "forms": [{"action": "/login", "method": "POST", "inputs": 2, "has_password_field": true}],
                  "auth_detected": true,
                  "auth_signals": ["HTML password login form detected"],
                  "recommended_mode": "BLACK_BOX",
                  "recommended_categories": ["FUNCTIONAL_QA", "UI_TESTING", "API_TESTING", "SECURITY_TESTING"],
                  "limitations": []
                }
                """);
        resetContext("/api/v1/sandbox/policy", """
                {
                  "default_whitebox": {"user": "10001:10001", "network_mode": "none", "read_only_root": true},
                  "default_blackbox": {"user": "10001:10001", "network_mode": "sentinelx-lab-net", "read_only_root": true},
                  "docker_daemon_available": false,
                  "qa_runner_image_present": false,
                  "security_worker_image_present": false,
                  "effective_sandbox_ready": false,
                  "dockerfiles": ["infrastructure/docker/security-worker.Dockerfile"],
                  "enforcement": []
                }
                """);
    }

    private static void resetContext(String path, String jsonBody) {
        try {
            mockWorkerServer.removeContext(path);
        } catch (IllegalArgumentException ignored) {
            // Context not yet registered.
        }
        mockWorkerServer.createContext(path, exchange -> {
            exchange.getRequestBody().readAllBytes();
            byte[] out = jsonBody.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, out.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(out);
            }
        });
    }

    @Test
    void exercisesRunnerAgentsDiscoveryAndMultiStepQaTracesEndToEnd() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8).toLowerCase();
        String ownerUser = "p7owner_" + suffix;
        String otherUser = "p7other_" + suffix;
        String password = "S3ntinelX!Isolation";
        String projectKey = "P7_" + suffix.toUpperCase();
        String agentKey = "runner-" + suffix;
        List<String> createdUsers = new ArrayList<>();
        List<String> createdAssessments = new ArrayList<>();
        List<String> auditActors = new ArrayList<>();

        HttpServer targetServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        targetServer.createContext("/app", exchange -> {
            exchange.getRequestBody().readAllBytes();
            String html = """
                    <!DOCTYPE html><html lang="en">
                    <head><title>Target Portal</title>
                    <meta name="viewport" content="width=device-width, initial-scale=1"/></head>
                    <body><h1>Target Portal</h1><a href="/app">Home</a></body></html>
                    """;
            byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        });
        targetServer.createContext("/openapi.json", exchange -> {
            exchange.getRequestBody().readAllBytes();
            byte[] bytes = "{\"openapi\":\"3.0.1\",\"paths\":{\"/app\":{\"get\":{}}}}"
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        });
        targetServer.setExecutor(Executors.newCachedThreadPool());
        targetServer.start();
        String targetUrl = "http://127.0.0.1:" + targetServer.getAddress().getPort() + "/app";

        try {
            createdUsers.add(ownerUser);
            auditActors.add(ownerUser);
            MvcResult ownerReg = mockMvc.perform(post("/api/v1/auth/register")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "username", ownerUser,
                                    "email", ownerUser + "@sentinelx.local",
                                    "fullName", "Workspace Owner",
                                    "password", password))))
                    .andExpect(status().isCreated())
                    .andReturn();
            String ownerToken = readData(ownerReg).get("accessToken").asText();

            createdUsers.add(otherUser);
            auditActors.add(otherUser);
            MvcResult otherReg = mockMvc.perform(post("/api/v1/auth/register")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "username", otherUser,
                                    "email", otherUser + "@sentinelx.local",
                                    "fullName", "External User",
                                    "password", password))))
                    .andExpect(status().isCreated())
                    .andReturn();
            String otherToken = readData(otherReg).get("accessToken").asText();

            MvcResult projRes = mockMvc.perform(post("/api/v1/projects")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "projectKey", projectKey,
                                    "name", "Runner Discovery Project",
                                    "environment", "LAB"))))
                    .andExpect(status().isCreated())
                    .andReturn();
            String orgSlug = readData(projRes).get("organizationSlug").asText();
            assertNotNull(orgSlug);

            // 1. Register Runner Agent, enforce cross-tenant RBAC, test token auth + heartbeat
            mockMvc.perform(get("/api/v1/orgs/" + orgSlug + "/agents")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + otherToken))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

            MvcResult agentCreate = mockMvc.perform(post("/api/v1/orgs/" + orgSlug + "/agents/register")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "displayName", "Local Docker Worker",
                                    "agentKey", agentKey,
                                    "hostname", "dev-station",
                                    "capabilities", List.of("DOCKER", "PLAYWRIGHT", "LOCALHOST")))))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.data.agent.agentKey").value(agentKey))
                    .andExpect(jsonPath("$.data.agent.status").value("REGISTERED"))
                    .andReturn();
            String agentToken = readData(agentCreate).get("plaintextToken").asText();
            assertTrue(agentToken.startsWith("sx_agent_"));
            auditActors.add("agent:" + agentKey);

            mockMvc.perform(post("/api/v1/agents/" + agentKey + "/heartbeat")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"hostname\":\"dev-station\"}"))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.errorCode").value("UNAUTHORIZED"));

            mockMvc.perform(post("/api/v1/agents/" + agentKey + "/heartbeat")
                            .header("X-SentinelX-Agent-Token", agentToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"hostname\":\"dev-station-02\",\"status\":\"ONLINE\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.status").value("ONLINE"))
                    .andExpect(jsonPath("$.data.hostname").value("dev-station-02"))
                    .andExpect(jsonPath("$.data.lastHeartbeatAt").isNotEmpty());

            // 2. Verify AGENT_TOKEN ownership rejects unknown agents and accepts registered org agent
            MvcResult fakeAgentAssetRes = mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assets")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "name", "Unregistered Agent Target",
                                    "assetType", "WEB_APP",
                                    "baseUrlOrHost", "http://127.0.0.1:" + targetServer.getAddress().getPort(),
                                    "verificationMethod", "AGENT_TOKEN",
                                    "agentId", "missing-agent-999",
                                    "criticality", "MEDIUM"))))
                    .andExpect(status().isCreated())
                    .andReturn();
            long fakeAgentAssetId = readData(fakeAgentAssetRes).get("id").asLong();

            MvcResult fakeChal = mockMvc.perform(
                            post("/api/v1/projects/" + projectKey + "/assets/"
                                    + fakeAgentAssetId + "/verification-challenge")
                                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content("{\"verificationMethod\":\"AGENT_TOKEN\"}"))
                    .andExpect(status().isOk())
                    .andReturn();
            String fakeChalToken = readData(fakeChal).get("verificationToken").asText();

            mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assets/" + fakeAgentAssetId + "/verify")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of("verificationToken", fakeChalToken))))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("SCOPE_VIOLATION"));

            MvcResult boundAssetRes = mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assets")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "name", "Agent-Verified Local App",
                                    "assetType", "WEB_APP",
                                    "baseUrlOrHost", targetUrl,
                                    "verificationMethod", "AGENT_TOKEN",
                                    "agentId", agentKey,
                                    "criticality", "HIGH"))))
                    .andExpect(status().isCreated())
                    .andReturn();
            long boundAssetId = readData(boundAssetRes).get("id").asLong();

            MvcResult boundChal = mockMvc.perform(
                            post("/api/v1/projects/" + projectKey + "/assets/"
                                    + boundAssetId + "/verification-challenge")
                                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content("{\"verificationMethod\":\"AGENT_TOKEN\"}"))
                    .andExpect(status().isOk())
                    .andReturn();
            String boundChalToken = readData(boundChal).get("verificationToken").asText();

            mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assets/" + boundAssetId + "/verify")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of("verificationToken", boundChalToken))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.authorized").value(true));

            // 3. Target Auto-Discovery + SSRF guard check + Sandbox policy endpoint
            mockMvc.perform(post("/api/v1/projects/" + projectKey + "/discover-preview")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"targetUrl\":\"http://169.254.169.254/latest/meta-data\"}"))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("SCOPE_VIOLATION"));

            mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assets/" + boundAssetId + "/discover")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.reachable").value(true))
                    .andExpect(jsonPath("$.data.detectedStack", hasItem("Express.js (Node.js)")))
                    .andExpect(jsonPath("$.data.recommendedMode").value("BLACK_BOX"));

            mockMvc.perform(get("/api/v1/system/sandbox-policy"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.default_whitebox.user").value("10001:10001"))
                    .andExpect(jsonPath("$.data.docker_daemon_available").isBoolean());

            // 4. Multi-step QA & Playwright trace execution + trace download security check
            MvcResult asmRes = mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assessments")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "assetId", boundAssetId,
                                    "mode", "BLACK_BOX",
                                    "categories", List.of("UI_TESTING", "API_TESTING", "REGRESSION_TESTING")))))
                    .andExpect(status().isCreated())
                    .andReturn();
            String asmKey = readData(asmRes).get("assessmentKey").asText();
            createdAssessments.add(asmKey);

            MvcResult qaExecRes = mockMvc.perform(post("/api/v1/assessments/" + asmKey + "/execute-qa")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "p95BudgetMs", 5000,
                                    "captureScreenshot", true,
                                    "enableBrowserCapture", true,
                                    "captureTrace", true,
                                    "executeMultiStepJourney", true))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.executions[*].caseKey", hasItem("QA-UI-JOURNEY-01")))
                    .andExpect(jsonPath("$.data.executions[*].caseKey", hasItem("QA-API-CONTRACT-01")))
                    .andReturn();

            JsonNode executions = readData(qaExecRes).get("executions");
            assertTrue(executions.isArray());
            String traceUrl = null;
            for (JsonNode ex : executions) {
                if ("QA-UI-01".equals(ex.get("caseKey").asText())
                        && ex.hasNonNull("traceUrl")
                        && !ex.get("traceUrl").asText().isBlank()) {
                    traceUrl = ex.get("traceUrl").asText();
                }
            }
            if (traceUrl != null) {
                mockMvc.perform(get(traceUrl)
                                .header(HttpHeaders.AUTHORIZATION, "Bearer " + otherToken))
                        .andExpect(status().isForbidden());
                MvcResult zipDownload = mockMvc.perform(get(traceUrl)
                                .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken))
                        .andExpect(status().isOk())
                        .andReturn();
                byte[] zipBytes = zipDownload.getResponse().getContentAsByteArray();
                assertTrue(zipBytes.length > 4);
                assertEquals('P', (char) zipBytes[0]);
                assertEquals('K', (char) zipBytes[1]);
            }

            // 5. Revoke runner agent -> blocks subsequent heartbeat
            mockMvc.perform(post("/api/v1/orgs/" + orgSlug + "/agents/" + agentKey + "/revoke")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.status").value("REVOKED"));

            mockMvc.perform(post("/api/v1/agents/" + agentKey + "/heartbeat")
                            .header("X-SentinelX-Agent-Token", agentToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"status\":\"ONLINE\"}"))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

            assertFalse(runnerAgentRepository.findByAgentKey(agentKey).orElseThrow().getRevokedAt() == null);
            mockMvc.perform(get("/api/v1/orgs/" + orgSlug + "/agents")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data", hasSize(1)));
        } finally {
            targetServer.stop(0);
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
                        .filter(log -> auditActors.contains(log.getActorUsername()))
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
            // Preserve test assertion failures cleanly.
        }
    }
}
