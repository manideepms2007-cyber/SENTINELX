package com.sentinelx;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasItem;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sentinelx.persistence.graph.AssetGraphService;
import com.sentinelx.persistence.redis.RedisStateService;
import com.sentinelx.persistence.repository.AssessmentRepository;
import com.sentinelx.persistence.repository.AuditLogRepository;
import com.sentinelx.persistence.repository.ExecutionJobRepository;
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
 * End-to-end verification covering execution job queue, concurrency quotas, self-hosted agent
 * token rotation, job lease isolation, OpenAPI mutation reporting, and artifact download streaming.
 */
@SpringBootTest
@EnabledIfEnvironmentVariable(named = "SENTINELX_DB_INTEGRATION", matches = "true")
class ExecutionManagerAndAgentIntegrationTest {

    @Autowired private WebApplicationContext webApplicationContext;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private UserRepository userRepository;
    @Autowired private OrganizationRepository organizationRepository;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private AssessmentRepository assessmentRepository;
    @Autowired private ExecutionJobRepository executionJobRepository;
    @Autowired private RunnerAgentRepository runnerAgentRepository;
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
    void orchestratesExecutionJobsAgentLeasesMultiTenantIsolationAndArtifacts() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8).toLowerCase();
        String ownerUser = "execowner_" + suffix;
        String otherUser = "execother_" + suffix;
        String password = "S3ntinelX!ExecMgr";
        String projectKey = "EXEC_" + suffix.toUpperCase();
        List<String> createdUsers = new ArrayList<>();
        List<String> createdAssessments = new ArrayList<>();

        HttpServer targetServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        targetServer.createContext("/", exchange -> {
            exchange.getRequestBody().readAllBytes();
            String html = "<!doctype html><html lang='en'><head><title>App</title></head>"
                    + "<body><main><h1>Portal</h1><form><input name='email' type='email'/>"
                    + "<button type='submit'>Save</button></form></main></body></html>";
            byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "text/html; charset=utf-8");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        });
        targetServer.createContext("/openapi.json", exchange -> {
            exchange.getRequestBody().readAllBytes();
            String spec = """
                    {"openapi":"3.0.1","paths":{"/api/health":{"get":{"responses":{"200":{"description":"ok"}}}}}}
                    """;
            byte[] bytes = spec.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        });
        targetServer.createContext("/api/health", exchange -> {
            exchange.getRequestBody().readAllBytes();
            int code = "POST".equals(exchange.getRequestMethod()) ? 405 : 200;
            byte[] bytes = "{\"ok\":true}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(code, bytes.length);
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
                                    "fullName", "Exec Owner"))))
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
                                    "fullName", "Other Org"))))
                    .andExpect(status().isCreated())
                    .andReturn();
            createdUsers.add(otherUser);
            String otherToken = readData(regOther).get("accessToken").asText();

            String ownerOrg = readData(mockMvc.perform(get("/api/v1/orgs")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken))
                    .andExpect(status().isOk()).andReturn()).get(0).get("slug").asText();
            String otherOrg = readData(mockMvc.perform(get("/api/v1/orgs")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + otherToken))
                    .andExpect(status().isOk()).andReturn()).get(0).get("slug").asText();

            mockMvc.perform(post("/api/v1/orgs/" + ownerOrg + "/projects")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "projectKey", projectKey,
                                    "name", "Execution Manager Suite",
                                    "environment", "LAB"))))
                    .andExpect(status().isCreated());

            long assetId = readData(mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assets")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "name", "Contract Lab",
                                    "assetType", "WEB_APP",
                                    "baseUrlOrHost", targetUrl,
                                    "criticality", "HIGH"))))
                    .andExpect(status().isCreated()).andReturn()).get("id").asLong();

            String vToken = readData(mockMvc.perform(post("/api/v1/projects/"
                            + projectKey + "/assets/" + assetId + "/verification-challenge")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"verificationMethod\":\"LOCAL_LAB\"}"))
                    .andExpect(status().isOk()).andReturn()).get("verificationToken").asText();

            mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assets/" + assetId + "/verify")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of("verificationToken", vToken))))
                    .andExpect(status().isOk());

            String assessmentKey = readData(mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assessments")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "assetId", assetId,
                                    "mode", "FULL",
                                    "fullAssessment", true))))
                    .andExpect(status().isCreated()).andReturn()).get("assessmentKey").asText();
            createdAssessments.add(assessmentKey);

            // 1. Sync QA execution with OpenAPI mutations + artifacts collection
            mockMvc.perform(post("/api/v1/assessments/" + assessmentKey + "/execute-qa")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "p95BudgetMs", 2000,
                                    "captureScreenshot", true,
                                    "enableBrowserCapture", false,
                                    "executeMultiStepJourney", true,
                                    "uiEngine", "PLAYWRIGHT",
                                    "runApiMutations", true))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.jobKey").isString())
                    .andExpect(jsonPath("$.data.executions[*].caseKey", hasItem("QA-API-CONTRACT-01")))
                    .andExpect(jsonPath("$.data.executions[*].caseKey", hasItem("QA-API-MUTATION-01")))
                    .andExpect(jsonPath("$.data.artifacts.length()").value(greaterThanOrEqualTo(2)));

            // 2. Register self-hosted agents in Org A and Org B, then rotate Org A token
            String agentKeyA = "runner-a-" + suffix;
            String agentKeyB = "runner-b-" + suffix;
            String initialTokenA = readData(mockMvc.perform(post("/api/v1/orgs/" + ownerOrg + "/agents/register")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "displayName", "Org A Runner",
                                    "agentKey", agentKeyA,
                                    "maxConcurrentJobs", 1))))
                    .andExpect(status().isCreated()).andReturn()).get("plaintextToken").asText();

            String rotatedTokenA = readData(mockMvc.perform(post(
                            "/api/v1/orgs/" + ownerOrg + "/agents/" + agentKeyA + "/rotate-token")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken))
                    .andExpect(status().isOk()).andReturn()).get("plaintextToken").asText();
            assertNotEquals(initialTokenA, rotatedTokenA);

            // Old token fails immediately after rotation
            mockMvc.perform(post("/api/v1/agents/" + agentKeyA + "/heartbeat")
                            .header("X-SentinelX-Agent-Token", initialTokenA))
                    .andExpect(status().isUnauthorized());

            String tokenB = readData(mockMvc.perform(post("/api/v1/orgs/" + otherOrg + "/agents/register")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + otherToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "displayName", "Org B Runner",
                                    "agentKey", agentKeyB))))
                    .andExpect(status().isCreated()).andReturn()).get("plaintextToken").asText();

            // 3. Enqueue self-hosted agent job + test org concurrency quota (DEVELOPER limit = 3 active)
            String jobKey1 = readData(mockMvc.perform(post("/api/v1/assessments/" + assessmentKey + "/jobs")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "jobType", "QA_PLAYWRIGHT_JOURNEY",
                                    "executionTarget", "SELF_HOSTED_AGENT",
                                    "agentKey", agentKeyA))))
                    .andExpect(status().isAccepted())
                    .andExpect(jsonPath("$.data.status").value("QUEUED"))
                    .andExpect(jsonPath("$.data.sandboxPolicy.user").value("10001:10001"))
                    .andReturn()).get("jobKey").asText();

            // Queue 2 more -> hits limit 3 -> 4th fails with 409 Conflict
            String jobKey2 = readData(mockMvc.perform(post("/api/v1/assessments/" + assessmentKey + "/jobs")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"executionTarget\":\"SELF_HOSTED_AGENT\"}"))
                    .andExpect(status().isAccepted()).andReturn()).get("jobKey").asText();
            String jobKey3 = readData(mockMvc.perform(post("/api/v1/assessments/" + assessmentKey + "/jobs")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"executionTarget\":\"SELF_HOSTED_AGENT\"}"))
                    .andExpect(status().isAccepted()).andReturn()).get("jobKey").asText();
            mockMvc.perform(post("/api/v1/assessments/" + assessmentKey + "/jobs")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"executionTarget\":\"SELF_HOSTED_AGENT\"}"))
                    .andExpect(status().isConflict());

            // Cancel extra queued jobs cleanly
            mockMvc.perform(post("/api/v1/jobs/" + jobKey2 + "/cancel")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.status").value("CANCELLED"));
            mockMvc.perform(post("/api/v1/jobs/" + jobKey3 + "/cancel")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken))
                    .andExpect(status().isOk());

            // 4. Org B agent gets 204 (cannot see Org A jobs); Org A agent leases jobKey1 cleanly
            mockMvc.perform(post("/api/v1/agents/" + agentKeyB + "/jobs/poll")
                            .header("X-SentinelX-Agent-Token", tokenB))
                    .andExpect(status().isNoContent());

            JsonNode leased = readData(mockMvc.perform(post("/api/v1/agents/" + agentKeyA + "/jobs/poll")
                            .header("X-SentinelX-Agent-Token", rotatedTokenA))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.job.jobKey").value(jobKey1))
                    .andReturn());
            String leaseToken = leased.get("leaseToken").asText();

            // Multi-tenant isolation: Org B agent cannot submit results for Org A job
            mockMvc.perform(post("/api/v1/agents/" + agentKeyB + "/jobs/" + jobKey1 + "/result")
                            .header("X-SentinelX-Agent-Token", tokenB)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "leaseToken", leaseToken,
                                    "status", "COMPLETED"))))
                    .andExpect(status().isForbidden());

            // Org A agent submits result + artifact; lease token cannot be replayed
            mockMvc.perform(post("/api/v1/agents/" + agentKeyA + "/jobs/" + jobKey1 + "/result")
                            .header("X-SentinelX-Agent-Token", rotatedTokenA)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "leaseToken", leaseToken,
                                    "status", "COMPLETED",
                                    "executionMode", "EPHEMERAL_DOCKER_SANDBOX",
                                    "containerName", "sentinelx-qa-test",
                                    "destroyed", true,
                                    "durationMs", 42,
                                    "checks", List.of(Map.of(
                                            "caseKey", "AGENT-SANDBOX-01",
                                            "title", "Isolated Agent Sandbox Check",
                                            "suiteType", "UI",
                                            "priority", "P1",
                                            "status", "PASSED",
                                            "durationMs", 40)),
                                    "artifacts", List.of(Map.of(
                                            "artifactType", "EXECUTION_LOG_TXT",
                                            "fileName", jobKey1 + "-log.txt",
                                            "contentType", "text/plain",
                                            "inlineText", "sandbox container destroyed cleanly"))))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.status").value("COMPLETED"));

            // Replay of consumed single-use leaseToken fails
            mockMvc.perform(post("/api/v1/agents/" + agentKeyA + "/jobs/" + jobKey1 + "/result")
                            .header("X-SentinelX-Agent-Token", rotatedTokenA)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "leaseToken", leaseToken,
                                    "status", "COMPLETED"))))
                    .andExpect(status().isUnauthorized());

            // Evidence list & authenticated download works; cross-tenant read denied
            JsonNode arts = readData(mockMvc.perform(get("/api/v1/assessments/" + assessmentKey + "/artifacts")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken))
                    .andExpect(status().isOk()).andReturn());
            long artifactId = arts.get(0).get("id").asLong();

            MvcResult dlRes = mockMvc.perform(get(
                            "/api/v1/assessments/" + assessmentKey + "/artifacts/" + artifactId + "/download")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken))
                    .andExpect(status().isOk())
                    .andReturn();
            assertTrue(dlRes.getResponse().getContentAsByteArray().length > 0);

            mockMvc.perform(get("/api/v1/assessments/" + assessmentKey + "/artifacts")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + otherToken))
                    .andExpect(status().isForbidden());
        } finally {
            targetServer.stop(0);
            for (String key : createdAssessments) {
                cleanupQuietly(() -> redisStateService.deleteKey("sentinelx:assessment:state:" + key));
                cleanupQuietly(() -> deleteScreenshotDirQuietly(Path.of("reports/qa/screenshots", key)));
                cleanupQuietly(() -> assessmentRepository.findByAssessmentKey(key).ifPresent(a -> {
                    executionJobRepository.deleteAll(
                            executionJobRepository.findByAssessmentIdOrderByCreatedAtDesc(a.getId()));
                    assessmentRepository.deleteById(a.getId());
                }));
            }
            cleanupQuietly(() -> redisStateService.evictAllowlist(projectKey));
            cleanupQuietly(() -> assetGraphService.deleteProjectSubgraph(projectKey));
            cleanupQuietly(() -> projectRepository.findByProjectKey(projectKey)
                    .ifPresent(p -> projectRepository.deleteById(p.getId())));
            cleanupQuietly(() -> {
                var logs = auditLogRepository.findAll().stream()
                        .filter(l -> createdUsers.contains(l.getActorUsername())
                                || l.getActorUsername().startsWith("agent:runner-"))
                        .toList();
                auditLogRepository.deleteAll(logs);
            });
            for (String username : createdUsers) {
                cleanupQuietly(() -> userRepository.findByUsername(username).ifPresent(user -> {
                    for (var org : organizationRepository.findByOwnerId(user.getId())) {
                        runnerAgentRepository.deleteAll(
                                runnerAgentRepository.findByOrganizationIdOrderByCreatedAtDesc(org.getId()));
                    }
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
            // Preserve test assertions.
        }
    }
}
