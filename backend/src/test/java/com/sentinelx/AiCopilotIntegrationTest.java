package com.sentinelx;

import static org.hamcrest.Matchers.hasItem;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sentinelx.persistence.repository.AuditLogRepository;
import com.sentinelx.persistence.repository.OrganizationRepository;
import com.sentinelx.persistence.repository.ProjectRepository;
import com.sentinelx.persistence.repository.RefreshTokenRepository;
import com.sentinelx.persistence.repository.TestCaseRepository;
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
 * Verifies AI Threat Intelligence, Chatbot, Error-Line Code Fix, and Optimizer APIs + tenant isolation.
 */
@SpringBootTest
@EnabledIfEnvironmentVariable(named = "SENTINELX_DB_INTEGRATION", matches = "true")
class AiCopilotIntegrationTest {

    private static HttpServer mockWorkerServer;

    @DynamicPropertySource
    static void registerWorkerProperties(DynamicPropertyRegistry registry) throws IOException {
        mockWorkerServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockWorkerServer.setExecutor(Executors.newCachedThreadPool());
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
    @Autowired private ObjectMapper objectMapper;
    @Autowired private UserRepository userRepository;
    @Autowired private OrganizationRepository organizationRepository;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private RefreshTokenRepository refreshTokenRepository;
    @Autowired private TestCaseRepository testCaseRepository;
    @Autowired private AuditLogRepository auditLogRepository;

    private MockMvc mockMvc;

    @BeforeEach
    void setup() {
        mockMvc = MockMvcBuilders.webAppContextSetup(webApplicationContext)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
    }

    @Test
    void executesAiThreatsFixOptimizeAndChatWithStrictTenantIsolation() throws Exception {
        mockWorkerServer.createContext("/api/v1/ai/", exchange -> {
            exchange.getRequestBody().readAllBytes();
            String path = exchange.getRequestURI().getPath();
            String body;
            if (path.endsWith("/threats")) {
                body = """
                        {
                          "project_key": "AI8",
                          "target_url": "http://127.0.0.1:8088",
                          "engine": "BUILTIN_AI_THREAT_ENGINE",
                          "risk_score": 42,
                          "risk_level": "HIGH",
                          "open_vulnerabilities_count": 1,
                          "open_qa_bugs_count": 0,
                          "severity_breakdown": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0},
                          "executive_summary": "AI Risk Score 42/100 grounded telemetry.",
                          "attack_chains": [],
                          "threats": [],
                          "safety_notice": "AI-GENERATED"
                        }
                        """;
            } else if (path.endsWith("/fix-code")) {
                body = """
                        {
                          "engine": "BUILTIN_AI_CODE_FIXER",
                          "language": "python",
                          "file_path": "app.py",
                          "error_line_number": 1,
                          "rule_id": "python.lang.security.audit.eval-exec-detected",
                          "cwe_id": "CWE-95",
                          "issue_summary": "Replaced eval() with ast.literal_eval()",
                          "explanation": "Eliminates arbitrary code execution.",
                          "original_code": "val = eval(raw)",
                          "fixed_code": "import ast\\nval = ast.literal_eval(raw)",
                          "unified_diff": "--- a/app.py\\n+++ b/app.py",
                          "changed_lines": [
                            {
                              "line_number": 1,
                              "original_line": "val = eval(raw)",
                              "fixed_line": "val = ast.literal_eval(raw)",
                              "reason": "Safe literal parser"
                            }
                          ],
                          "verification_steps": ["Run pytest and Retest"],
                          "safety_notice": "AI-GENERATED"
                        }
                        """;
            } else if (path.endsWith("/optimize-code")) {
                body = """
                        {
                          "engine": "BUILTIN_AI_CODE_OPTIMIZER",
                          "language": "sql",
                          "optimizations_count": 1,
                          "estimated_complexity_before": "Full row scan",
                          "estimated_complexity_after": "Bounded projection",
                          "speedup_summary": "Added explicit column projection and LIMIT 100",
                          "original_code": "SELECT * FROM users;",
                          "optimized_code": "SELECT id, created_at FROM users LIMIT 100;",
                          "unified_diff": "--- a/q.sql\\n+++ b/q.sql",
                          "optimizations": [
                            {
                              "category": "SQL_PROJECTION",
                              "title": "Replace SELECT *",
                              "line_number": 1,
                              "complexity_before": "Full",
                              "complexity_after": "Bounded",
                              "impact": "HIGH",
                              "explanation": "Narrow columns"
                            }
                          ],
                          "safety_notice": "AI-GENERATED"
                        }
                        """;
            } else if (path.endsWith("/root-cause")) {
                body = """
                        {
                          "project_key": "AI8",
                          "engine": "BUILTIN_AI_RCA_ENGINE",
                          "primary_category": "APP_BUG",
                          "faithfulness_score": 1.0,
                          "observed_facts_count": 1,
                          "inferred_count": 0,
                          "hypotheses_count": 0,
                          "correlated_signals": ["QA_APP_DEFECT_CHAIN"],
                          "hypotheses": [
                            {
                              "hypothesis_id": "RCA-01",
                              "category": "APP_BUG",
                              "title": "Application runtime failure correlated cleanly",
                              "evidence_level": "CONFIRMED",
                              "confidence": 0.91,
                              "root_cause_summary": "NullPointerException in API handler",
                              "causal_chain": ["Probe sent malformed payload", "Unhandled 500 returned"],
                              "evidence_refs": [
                                {
                                  "source_type": "EXECUTION",
                                  "ref_id": "QA-API-01",
                                  "snippet": "HTTP 500 on /api/items"
                                }
                              ],
                              "recommended_action": "Add request validation guard",
                              "verification_step": "Re-run QA-API-01"
                            }
                          ],
                          "executive_summary": "Confirmed APP_BUG rooted in missing payload check.",
                          "safety_notice": "EVIDENCE-GROUNDED AI RCA"
                        }
                        """;
            } else if (path.endsWith("/generate-tests")) {
                body = """
                        {
                          "project_key": "AI8",
                          "engine": "BUILTIN_AI_TEST_GENERATOR",
                          "generated_count": 1,
                          "skipped_duplicate_count": 0,
                          "skipped_destructive_count": 1,
                          "test_cases": [
                            {
                              "spec_key": "AI-GEN-API-01",
                              "suite_type": "API",
                              "title": "Contract guard on /api/items",
                              "target_url": "http://127.0.0.1:8088",
                              "priority": "P0",
                              "framework": "REST_ASSURED",
                              "rationale": "Prevents 500 regression on malformed JSON",
                              "evidence_level": "CONFIRMED",
                              "cited_refs": ["QA-API-01"],
                              "steps_or_assertions": ["POST malformed JSON -> assert HTTP 400"],
                              "code_preview": "assertEquals(400, res.statusCode());",
                              "dedup_fingerprint": "fp-ai-gen-api-01",
                              "requires_human_review": true,
                              "review_status": "PENDING_REVIEW"
                            }
                          ],
                          "guardrails_applied": ["ANTI_DUPLICATE_SHA256_DEDUP"],
                          "safety_notice": "AI-GENERATED TEST SPECS"
                        }
                        """;
            } else if (path.endsWith("/providers")) {
                body = """
                        {
                          "free_only_default": true,
                          "providers": [
                            {
                              "provider_id": "gemini",
                              "display_name": "Google Gemini (AI Studio)",
                              "cost_tier": "FREE_TIER",
                              "is_free_tier": true,
                              "configured": false,
                              "model": "gemini-2.0-flash",
                              "env_vars": ["GEMINI_API_KEY"],
                              "free_quota_note": "Free tier",
                              "signup_url": "https://aistudio.google.com/apikey"
                            }
                          ]
                        }
                        """;
            } else {
                body = """
                        {
                          "project_key": "AI8",
                          "intent": "THREAT_ANALYSIS",
                          "mode": "BUILTIN_AI_ENGINE",
                          "reply": "Grounded AI copilot reply for workspace.",
                          "referenced_ids": [],
                          "code_fix": null,
                          "optimization": null,
                          "threat_overview": null,
                          "suggested_prompts": ["Fix line 1", "Optimize SQL"],
                          "safety_notice": "AI-GENERATED"
                        }
                        """;
            }
            byte[] raw = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, raw.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(raw);
            }
        });

        String suffix = UUID.randomUUID().toString().substring(0, 8).toLowerCase();
        String owner = "aiowner_" + suffix;
        String attacker = "aiattacker_" + suffix;
        String password = "S3ntinelX!AiLab";
        String projectKey = "AI8_" + suffix.toUpperCase();
        List<String> createdUsers = new ArrayList<>();

        try {
            MvcResult regOwner = mockMvc.perform(post("/api/v1/auth/register")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "username", owner,
                                    "email", owner + "@sentinelx.local",
                                    "password", password,
                                    "fullName", "AI Owner"))))
                    .andExpect(status().isCreated())
                    .andReturn();
            createdUsers.add(owner);
            String ownerToken = readData(regOwner).get("accessToken").asText();

            MvcResult regAttacker = mockMvc.perform(post("/api/v1/auth/register")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "username", attacker,
                                    "email", attacker + "@sentinelx.local",
                                    "password", password,
                                    "fullName", "Attacker User"))))
                    .andExpect(status().isCreated())
                    .andReturn();
            createdUsers.add(attacker);
            String attackerToken = readData(regAttacker).get("accessToken").asText();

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
                                    "name", "AI Copilot Security Lab",
                                    "environment", "LAB"))))
                    .andExpect(status().isCreated());

            // 1. Cross-tenant caller is blocked with 403 ACCESS_DENIED
            mockMvc.perform(post("/api/v1/projects/" + projectKey + "/ai/threats")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + attackerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{}"))
                    .andExpect(status().isForbidden());

            // 2. Owner executes all 4 AI endpoints
            mockMvc.perform(post("/api/v1/projects/" + projectKey + "/ai/threats")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.riskLevel").value("HIGH"))
                    .andExpect(jsonPath("$.data.riskScore").value(42));

            mockMvc.perform(post("/api/v1/projects/" + projectKey + "/ai/fix-code")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "code", "val = eval(raw)",
                                    "language", "python",
                                    "filePath", "app.py",
                                    "lineNumber", 1))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.errorLineNumber").value(1))
                    .andExpect(jsonPath("$.data.fixedCode").value("import ast\nval = ast.literal_eval(raw)"));

            mockMvc.perform(post("/api/v1/projects/" + projectKey + "/ai/optimize-code")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "code", "SELECT * FROM users;",
                                    "language", "sql"))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.optimizationsCount").value(1));

            mockMvc.perform(post("/api/v1/projects/" + projectKey + "/ai/chat")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "message", "Summarize threats for my project"))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.intent").value("THREAT_ANALYSIS"));

            // 3. Owner executes Evidence-Grounded Root-Cause Analysis & history
            mockMvc.perform(post("/api/v1/projects/" + projectKey + "/ai/root-cause")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"logs\":[\"ERROR HTTP 500 NullPointerException\"]}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.primaryCategory").value("APP_BUG"))
                    .andExpect(jsonPath("$.data.faithfulnessScore").value(1.0))
                    .andExpect(jsonPath("$.data.reportId").isNumber());

            mockMvc.perform(get("/api/v1/projects/" + projectKey + "/ai/root-cause/history")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data[0].primaryCategory").value("APP_BUG"));

            mockMvc.perform(get("/api/v1/projects/" + projectKey + "/ai/providers")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.freeOnlyDefault").value(true))
                    .andExpect(jsonPath("$.data.providers[0].providerId").value("gemini"));

            // 4. Owner generates human-reviewed test specs and approves into test_cases
            MvcResult genRes = mockMvc.perform(post("/api/v1/projects/" + projectKey + "/ai/generate-tests")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.generatedCount").value(1))
                    .andExpect(jsonPath("$.data.testCases[0].reviewStatus").value("PENDING_REVIEW"))
                    .andReturn();

            long specId = readData(genRes).get("testCases").get(0).get("id").asLong();
            mockMvc.perform(patch("/api/v1/projects/" + projectKey + "/ai/generated-tests/" + specId + "/review")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"decision\":\"APPROVED\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.reviewStatus").value("APPROVED"))
                    .andExpect(jsonPath("$.data.requiresHumanReview").value(false));

            mockMvc.perform(patch("/api/v1/projects/" + projectKey + "/ai/generated-tests/" + specId + "/review")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + attackerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"decision\":\"REJECTED\"}"))
                    .andExpect(status().isForbidden());

            Long projectId = projectRepository.findByProjectKey(projectKey).orElseThrow().getId();
            assertTrue(testCaseRepository.findByProjectIdAndCaseKey(projectId, "AI-GEN-API-01-" + specId).isPresent());

            List<String> actions = auditLogRepository.findAll().stream()
                    .filter(a -> owner.equals(a.getActorUsername()))
                    .map(a -> a.getAction())
                    .toList();
            assertEquals(7, actions.stream()
                    .filter(act -> act.startsWith("AI_"))
                    .distinct()
                    .count());
            assertTrue(actions.contains("AI_CODE_FIX"));
            assertTrue(actions.contains("AI_CODE_OPTIMIZE"));
            assertTrue(actions.contains("AI_RCA_ANALYZED"));
            assertTrue(actions.contains("AI_TEST_SPEC_REVIEWED"));

            // Also verify system modules lists ai-engine as ACTIVE
            mockMvc.perform(get("/api/v1/system/modules"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data[*].id", hasItem("ai-engine")));
        } finally {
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
            // Preserve test assertion failures.
        }
    }
}
