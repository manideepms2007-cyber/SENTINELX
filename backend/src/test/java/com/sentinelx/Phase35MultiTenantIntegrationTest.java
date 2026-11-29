package com.sentinelx;

import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasSize;
import static org.junit.jupiter.api.Assertions.assertEquals;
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
import com.sentinelx.persistence.repository.OrganizationRepository;
import com.sentinelx.persistence.repository.ProjectRepository;
import com.sentinelx.persistence.repository.RefreshTokenRepository;
import com.sentinelx.persistence.repository.UserRepository;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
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
 * End-to-end Phase 3.5 verification against PostgreSQL V4, Redis, and Neo4j covering
 * multi-tenant workspaces, cross-tenant isolation, self-service verification, API keys, and assessments.
 */
@SpringBootTest
@EnabledIfEnvironmentVariable(named = "SENTINELX_DB_INTEGRATION", matches = "true")
class Phase35MultiTenantIntegrationTest {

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
    void enforcesTenantIsolationSelfServiceOnboardingApiKeysAndAssessmentsEndToEnd() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8).toLowerCase();
        String devA = "deva_" + suffix;
        String devB = "devb_" + suffix;
        String password = "S3ntinelX!SaaS2026";
        String projectKey = "SAAS_" + suffix.toUpperCase();
        List<String> createdUsers = new ArrayList<>();
        List<String> createdAssessmentKeys = new ArrayList<>();

        try {
            MvcResult regA = mockMvc.perform(post("/api/v1/auth/register")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "username", devA,
                                    "email", devA + "@sentinelx.local",
                                    "password", password,
                                    "fullName", "Developer Alpha"))))
                    .andExpect(status().isCreated())
                    .andReturn();
            createdUsers.add(devA);
            String tokenA = readData(regA).get("accessToken").asText();

            MvcResult regB = mockMvc.perform(post("/api/v1/auth/register")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "username", devB,
                                    "email", devB + "@sentinelx.local",
                                    "password", password,
                                    "fullName", "Developer Beta"))))
                    .andExpect(status().isCreated())
                    .andReturn();
            createdUsers.add(devB);
            String tokenB = readData(regB).get("accessToken").asText();

            MvcResult orgsA = mockMvc.perform(get("/api/v1/orgs")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenA))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data", hasSize(1)))
                    .andReturn();
            String orgSlugA = readData(orgsA).get(0).get("slug").asText();

            // Developer Alpha creates project inside their workspace org
            mockMvc.perform(post("/api/v1/orgs/" + orgSlugA + "/projects")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenA)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "projectKey", projectKey,
                                    "name", "SentinelX Demo App",
                                    "environment", "STAGING"))))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.data.organizationSlug").value(orgSlugA));

            // Developer Alpha onboards app with repository URL
            MvcResult assetRes = mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assets")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenA)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "name", "SentinelX Demo Web",
                                    "assetType", "WEB_APP",
                                    "baseUrlOrHost", "http://localhost:3001",
                                    "repositoryUrl", "https://github.com/sentinelx/demo-target",
                                    "criticality", "HIGH"))))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.data.authorized").value(false))
                    .andReturn();
            long assetId = readData(assetRes).get("id").asLong();

            // Unverified asset blocks assessment start
            mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assessments")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenA)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "assetId", assetId,
                                    "mode", "FULL",
                                    "fullAssessment", true))))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("SCOPE_VIOLATION"));

            // Self-service LOCAL_LAB challenge + verify
            MvcResult challengeRes = mockMvc.perform(post("/api/v1/projects/"
                            + projectKey + "/assets/" + assetId + "/verification-challenge")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenA)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"verificationMethod\":\"LOCAL_LAB\"}"))
                    .andExpect(status().isOk())
                    .andReturn();
            String verifyToken = readData(challengeRes).get("verificationToken").asText();

            mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assets/" + assetId + "/verify")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenA)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of("verificationToken", verifyToken))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.authorized").value(true));

            // Strict cross-tenant isolation: Developer Beta gets 403 on Alpha's org & project
            mockMvc.perform(get("/api/v1/orgs/" + orgSlugA)
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenB))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

            mockMvc.perform(get("/api/v1/projects/" + projectKey)
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenB))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

            // Alpha creates a scoped API key and triggers a FULL assessment + retest
            MvcResult keyRes = mockMvc.perform(post("/api/v1/orgs/" + orgSlugA + "/api-keys")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenA)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "name", "CI Pipeline",
                                    "projectKey", projectKey,
                                    "scopes", List.of("READ", "ASSESS_RUN")))))
                    .andExpect(status().isCreated())
                    .andReturn();
            long keyId = readData(keyRes).get("key").get("id").asLong();
            String plaintextKey = readData(keyRes).get("plaintextKey").asText();

            MvcResult assessRes = mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assessments")
                            .header("X-API-Key", plaintextKey)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "assetId", assetId,
                                    "mode", "FULL",
                                    "fullAssessment", true))))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.data.categories", hasSize(10)))
                    .andExpect(jsonPath("$.data.triggerSource").value("REST_API"))
                    .andReturn();
            String assessmentKey = readData(assessRes).get("assessmentKey").asText();
            createdAssessmentKeys.add(assessmentKey);
            assertEquals("QUEUED", redisStateService.getAssessmentState(assessmentKey).get("status"));

            MvcResult retestRes = mockMvc.perform(post("/api/v1/assessments/" + assessmentKey + "/retest")
                            .header("X-API-Key", plaintextKey))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.data.parentAssessmentKey").value(assessmentKey))
                    .andExpect(jsonPath("$.data.triggerSource").value("RETEST"))
                    .andReturn();
            createdAssessmentKeys.add(readData(retestRes).get("assessmentKey").asText());

            mockMvc.perform(get("/api/v1/projects/" + projectKey + "/assessments")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenA))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data[*].assessmentKey", hasItem(assessmentKey)));

            // Revoke API key -> blocked with 401
            mockMvc.perform(post("/api/v1/orgs/" + orgSlugA + "/api-keys/" + keyId + "/revoke")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenA))
                    .andExpect(status().isOk());

            mockMvc.perform(get("/api/v1/projects/" + projectKey + "/assessments")
                            .header("X-API-Key", plaintextKey))
                    .andExpect(status().isUnauthorized());
        } finally {
            for (String key : createdAssessmentKeys) {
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
        JsonNode root = objectMapper.readTree(result.getResponse().getContentAsString());
        return root.get("data");
    }

    private static void cleanupQuietly(Runnable action) {
        try {
            action.run();
        } catch (RuntimeException ignored) {
            // Preserve original test failure details.
        }
    }
}

