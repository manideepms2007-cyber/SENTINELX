package com.sentinelx;

import static org.hamcrest.Matchers.hasItem;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sentinelx.persistence.graph.AssetGraphService;
import com.sentinelx.persistence.redis.RedisStateService;
import com.sentinelx.persistence.repository.AuditLogRepository;
import com.sentinelx.persistence.repository.OrganizationRepository;
import com.sentinelx.persistence.repository.ProjectRepository;
import com.sentinelx.persistence.repository.RefreshTokenRepository;
import com.sentinelx.persistence.repository.RoleRepository;
import com.sentinelx.persistence.repository.UserRepository;
import com.sentinelx.persistence.entity.UserEntity;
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
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * End-to-end Phase 3 verification covering JWT auth, refresh rotation, Redis logout revocation,
 * account lockouts, RBAC boundaries, target allowlisting, and persistent security audit logs.
 */
@SpringBootTest
@EnabledIfEnvironmentVariable(named = "SENTINELX_DB_INTEGRATION", matches = "true")
class Phase3SecurityIntegrationTest {

    @Autowired private WebApplicationContext webApplicationContext;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private UserRepository userRepository;
    @Autowired private RoleRepository roleRepository;
    @Autowired private RefreshTokenRepository refreshTokenRepository;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private OrganizationRepository organizationRepository;
    @Autowired private AuditLogRepository auditLogRepository;
    @Autowired private RedisStateService redisStateService;
    @Autowired private AssetGraphService assetGraphService;
    @Autowired private PasswordEncoder passwordEncoder;

    private MockMvc mockMvc;

    @BeforeEach
    void setupMockMvc() {
        this.mockMvc = MockMvcBuilders.webAppContextSetup(webApplicationContext)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
    }

    @Test
    void enforcesJwtRefreshLockoutRbacAndTargetScopeEndToEnd() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8).toLowerCase();
        String adminUser = "admin_" + suffix;
        String analystUser = "analyst_" + suffix;
        String viewerUser = "viewer_" + suffix;
        String strictViewerUser = "roviewer_" + suffix;
        String password = "S3ntinelX!Pass2026";
        String projectKey = "SCOPE_" + suffix.toUpperCase();

        List<String> createdUsernames = new ArrayList<>();
        try {
            // Seed an initial user so public /register enforces VIEWER-only non-bootstrap assignment,
            // and create an explicit ADMINISTRATOR directly via repository for isolated RBAC verification.
            UserEntity adminEntity = new UserEntity();
            adminEntity.setUsername(adminUser);
            adminEntity.setEmail(adminUser + "@sentinelx.local");
            adminEntity.setPasswordHash(passwordEncoder.encode(password));
            adminEntity.setFullName("Phase3 Admin");
            adminEntity.setRole(roleRepository.findByName("ADMINISTRATOR").orElseThrow());
            adminEntity.setEnabled(true);
            userRepository.saveAndFlush(adminEntity);
            createdUsernames.add(adminUser);

            // 1. Public registration defaults to VIEWER when users already exist
            MvcResult viewerReg = mockMvc.perform(post("/api/v1/auth/register")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "username", viewerUser,
                                    "email", viewerUser + "@sentinelx.local",
                                    "password", password,
                                    "fullName", "Phase3 Viewer"))))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.data.user.role").value("VIEWER"))
                    .andReturn();
            createdUsernames.add(viewerUser);
            String viewerToken = readData(viewerReg).get("accessToken").asText();

            // 2. Login as ADMINISTRATOR + verify token refresh rotation & reuse detection
            MvcResult adminLogin = mockMvc.perform(post("/api/v1/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "username", adminUser,
                                    "password", password))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.user.role").value("ADMINISTRATOR"))
                    .andReturn();
            JsonNode adminAuth = readData(adminLogin);
            String adminAccess = adminAuth.get("accessToken").asText();
            String firstRefresh = adminAuth.get("refreshToken").asText();

            MvcResult refreshed = mockMvc.perform(post("/api/v1/auth/refresh")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of("refreshToken", firstRefresh))))
                    .andExpect(status().isOk())
                    .andReturn();
            JsonNode rotatedAuth = readData(refreshed);
            String rotatedRefresh = rotatedAuth.get("refreshToken").asText();
            assertNotEquals(firstRefresh, rotatedRefresh);
            adminAccess = rotatedAuth.get("accessToken").asText();

            // Reusing the previously rotated refresh token is blocked and revokes active tokens
            mockMvc.perform(post("/api/v1/auth/refresh")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of("refreshToken", firstRefresh))))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.errorCode").value("UNAUTHORIZED"));

            // Admin creates a SECURITY_ANALYST account via RBAC-protected admin endpoint
            mockMvc.perform(post("/api/v1/admin/users")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminAccess)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "username", analystUser,
                                    "email", analystUser + "@sentinelx.local",
                                    "password", password,
                                    "fullName", "Phase3 Analyst",
                                    "role", "SECURITY_ANALYST"))))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.data.role").value("SECURITY_ANALYST"));
            createdUsernames.add(analystUser);

            // 3. RBAC enforcement checks for platform VIEWER accounts
            mockMvc.perform(get("/api/v1/admin/users")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + viewerToken))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

            mockMvc.perform(post("/api/v1/admin/users")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminAccess)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "username", strictViewerUser,
                                    "email", strictViewerUser + "@sentinelx.local",
                                    "password", password,
                                    "fullName", "Strict ReadOnly Viewer",
                                    "role", "VIEWER"))))
                    .andExpect(status().isCreated());
            createdUsernames.add(strictViewerUser);

            MvcResult roViewerLogin = mockMvc.perform(post("/api/v1/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "username", strictViewerUser,
                                    "password", password))))
                    .andExpect(status().isOk())
                    .andReturn();
            String roViewerToken = readData(roViewerLogin).get("accessToken").asText();

            mockMvc.perform(post("/api/v1/projects")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + roViewerToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "projectKey", projectKey,
                                    "name", "Forbidden Project"))))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

            // 4. Account lockout after 5 wrong-password login attempts + Admin unlock
            for (int i = 0; i < 4; i++) {
                mockMvc.perform(post("/api/v1/auth/login")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(Map.of(
                                        "username", viewerUser,
                                        "password", "WrongPassword123!"))))
                        .andExpect(status().isUnauthorized());
            }
            // 5th failure triggers lock
            mockMvc.perform(post("/api/v1/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "username", viewerUser,
                                    "password", "WrongPassword123!"))))
                    .andExpect(status().isUnauthorized());

            // Subsequent attempt returns 423 LOCKED even with correct password
            mockMvc.perform(post("/api/v1/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "username", viewerUser,
                                    "password", password))))
                    .andExpect(status().isLocked())
                    .andExpect(jsonPath("$.errorCode").value("ACCOUNT_LOCKED"));

            Long viewerId = userRepository.findByUsername(viewerUser).orElseThrow().getId();
            mockMvc.perform(patch("/api/v1/admin/users/" + viewerId + "/status")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminAccess)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"enabled\":true,\"unlock\":true}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.failedLoginAttempts").value(0));

            // 5. Analyst creates project and registers an asset (starts unauthorized)
            MvcResult analystLogin = mockMvc.perform(post("/api/v1/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "username", analystUser,
                                    "password", password))))
                    .andExpect(status().isOk())
                    .andReturn();
            String analystToken = readData(analystLogin).get("accessToken").asText();

            mockMvc.perform(post("/api/v1/projects")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + analystToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "projectKey", projectKey,
                                    "name", "Juice Shop Auth Scope " + suffix,
                                    "environment", "LAB"))))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.data.projectKey").value(projectKey));

            MvcResult assetRes = mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assets")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + analystToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "name", "Juice Shop Lab",
                                    "assetType", "WEB_APP",
                                    "baseUrlOrHost", "http://localhost:3001",
                                    "criticality", "HIGH"))))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.data.authorized").value(false))
                    .andReturn();
            long assetId = readData(assetRes).get("id").asLong();

            // Unapproved asset is blocked by target scope guard
            mockMvc.perform(post("/api/v1/projects/" + projectKey + "/scope/validate")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + analystToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"targetUrl\":\"http://localhost:3001/rest/user/login\"}"))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("SCOPE_VIOLATION"));

            // Non-admin (analyst) cannot self-approve target authorization
            mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assets/" + assetId + "/authorize")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + analystToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationRef\":\"BYPASS-ATTEMPT\"}"))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

            // Administrator approves asset -> allowlist cached in Redis + scope check passes
            mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assets/" + assetId + "/authorize")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminAccess)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationRef\":\"AUTH-LAB-" + suffix + "\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.authorized").value(true));

            assertTrue(redisStateService.getCachedAllowlist(projectKey).orElseThrow()
                    .contains("http://localhost:3001"));

            mockMvc.perform(post("/api/v1/projects/" + projectKey + "/scope/validate")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + analystToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"targetUrl\":\"http://localhost:3001/rest/user/login\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.authorized").value(true))
                    .andExpect(jsonPath("$.data.matchedAssetId").value(assetId));

            // External host, wrong port, subdomain spoof, metadata IP, and creds still blocked
            for (String blockedUrl : List.of(
                    "https://example.com",
                    "http://localhost:5433",
                    "http://localhost.attacker.test:3001",
                    "http://169.254.169.254/latest/meta-data",
                    "http://user:pass@localhost:3001")) {
                mockMvc.perform(post("/api/v1/projects/" + projectKey + "/scope/validate")
                                .header(HttpHeaders.AUTHORIZATION, "Bearer " + analystToken)
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(Map.of("targetUrl", blockedUrl))))
                        .andExpect(status().isForbidden())
                        .andExpect(jsonPath("$.errorCode").value("SCOPE_VIOLATION"));
            }

            // Revocation blocks target again and updates Redis allowlist
            mockMvc.perform(post("/api/v1/projects/" + projectKey + "/assets/" + assetId + "/revoke")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminAccess))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.authorized").value(false));
            assertFalse(redisStateService.getCachedAllowlist(projectKey).orElseThrow()
                    .contains("http://localhost:3001"));

            // 6. Audit logs endpoint captures security actions
            mockMvc.perform(get("/api/v1/audit-logs")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminAccess))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data[*].action", hasItem("ASSET_AUTHORIZED")))
                    .andExpect(jsonPath("$.data[*].action", hasItem("SCOPE_VALIDATION")));

            // 7. Logout revokes access token immediately via Redis blacklist
            mockMvc.perform(post("/api/v1/auth/logout")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + analystToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{}"))
                    .andExpect(status().isOk());

            mockMvc.perform(get("/api/v1/auth/me")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + analystToken))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.errorCode").value("UNAUTHORIZED"));

            // Re-login as viewer after unlock also works cleanly
            MvcResult viewerLogin = mockMvc.perform(post("/api/v1/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "username", viewerUser,
                                    "password", password))))
                    .andExpect(status().isOk())
                    .andReturn();
            assertEquals("VIEWER", readData(viewerLogin).get("user").get("role").asText());
        } finally {
            cleanupQuietly(() -> redisStateService.evictAllowlist(projectKey));
            cleanupQuietly(() -> assetGraphService.deleteProjectSubgraph(projectKey));
            cleanupQuietly(() -> projectRepository.findByProjectKey(projectKey)
                    .ifPresent(p -> projectRepository.deleteById(p.getId())));
            cleanupQuietly(() -> {
                var logs = auditLogRepository.findAll().stream()
                        .filter(log -> createdUsernames.contains(log.getActorUsername()))
                        .toList();
                auditLogRepository.deleteAll(logs);
            });
            for (String username : createdUsernames) {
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
            // Preserve original assertion failures during test cleanup.
        }
    }
}
