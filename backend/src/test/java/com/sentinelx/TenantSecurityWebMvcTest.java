package com.sentinelx;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sentinelx.apigateway.CorrelationIdFilter;
import com.sentinelx.authentication.AdminUserController;
import com.sentinelx.authentication.AuthProperties;
import com.sentinelx.authentication.AuthService;
import com.sentinelx.authentication.JwtTokenService;
import com.sentinelx.authentication.SecurityConfiguration;
import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.orchestration.AssessmentController;
import com.sentinelx.orchestration.AssessmentService;
import com.sentinelx.orchestration.dto.AssessmentDtos.AssessmentSummary;
import com.sentinelx.persistence.entity.ApiKeyEntity;
import com.sentinelx.persistence.entity.OrganizationEntity;
import com.sentinelx.persistence.entity.RoleEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.redis.RedisStateService;
import com.sentinelx.persistence.repository.ApiKeyRepository;
import com.sentinelx.persistence.repository.AuditLogRepository;
import com.sentinelx.persistence.repository.UserRepository;
import java.lang.reflect.Field;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest({AssessmentController.class, AdminUserController.class})
@Import({
    CorrelationIdFilter.class,
    SecurityConfiguration.class
})
class TenantSecurityWebMvcTest {

    @TestConfiguration
    static class JwtTestConfig {
        @Bean
        JwtTokenService jwtTokenService(ObjectMapper objectMapper) {
            AuthProperties props = new AuthProperties();
            props.getJwt().setSecret("sentinelx-webmvc-test-jwt-secret-at-least-32-bytes");
            return new JwtTokenService(props, objectMapper);
        }
    }

    @Autowired private MockMvc mockMvc;
    @Autowired private JwtTokenService jwtTokenService;

    @MockitoBean private RedisStateService redisStateService;
    @MockitoBean private UserRepository userRepository;
    @MockitoBean private ApiKeyRepository apiKeyRepository;
    @MockitoBean private AssessmentService assessmentService;
    @MockitoBean private AuthService authService;
    @MockitoBean private AuditLogRepository auditLogRepository;

    @Test
    void apiKeyCannotAccessAdminEndpointsAndValidKeyRunsScopedAssessment() throws Exception {
        String rawKey = "sx_live_ci_test_key_001";
        String keyHash = jwtTokenService.sha256Hex(rawKey);

        RoleEntity adminRole = new RoleEntity();
        adminRole.setName("ADMINISTRATOR");
        UserEntity owner = new UserEntity();
        setId(owner, 1L);
        owner.setUsername("ci-owner");
        owner.setRole(adminRole);
        owner.setEnabled(true);

        OrganizationEntity org = new OrganizationEntity();
        setId(org, 5L);
        org.setSlug("ws-ci");

        ApiKeyEntity apiKey = new ApiKeyEntity();
        setId(apiKey, 15L);
        apiKey.setOrganization(org);
        apiKey.setCreatedBy(owner);
        apiKey.setKeyPrefix("sx_live_ci");
        apiKey.setKeyHash(keyHash);
        apiKey.setScopes("READ,ASSESS_RUN");

        when(apiKeyRepository.findByKeyHash(keyHash)).thenReturn(Optional.of(apiKey));
        when(apiKeyRepository.save(any(ApiKeyEntity.class))).thenAnswer(inv -> inv.getArgument(0));
        when(assessmentService.createAssessment(eq("SHOP"), any(), any(SentinelUserPrincipal.class), any()))
                .thenReturn(new AssessmentSummary(
                        99L, "ASM-TEST001", "ws-ci", "SHOP", 1L, "Shop App",
                        "http://localhost:3001", null, "BLACK_BOX",
                        List.of("API_TESTING", "SECURITY_TESTING"), "QUEUED",
                        "REST_API", null, "ci-owner", Map.of(), null, null, Instant.now()));

        // Invalid API key yields 401
        mockMvc.perform(post("/api/v1/projects/SHOP/assessments")
                        .header("X-API-Key", "sx_live_invalid")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"assetId\":1,\"mode\":\"BLACK_BOX\",\"categories\":[\"API_TESTING\"]}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.errorCode").value("UNAUTHORIZED"));

        // Even an Admin-created API key gets ROLE_API_KEY and is blocked from /api/v1/admin/users
        mockMvc.perform(get("/api/v1/admin/users")
                        .header("X-API-Key", rawKey))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

        // Valid API key creates assessment cleanly
        mockMvc.perform(post("/api/v1/projects/SHOP/assessments")
                        .header("X-API-Key", rawKey)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"assetId\":1,\"mode\":\"BLACK_BOX\",\"categories\":[\"API_TESTING\"]}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.data.assessmentKey").value("ASM-TEST001"));

        // Revoked key yields 401
        apiKey.setRevokedAt(Instant.now());
        mockMvc.perform(post("/api/v1/projects/SHOP/assessments")
                        .header("X-API-Key", rawKey)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"assetId\":1,\"mode\":\"BLACK_BOX\",\"categories\":[\"API_TESTING\"]}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void tenantServiceAccessDeniedSurfacesStructuredForbiddenEnvelope() throws Exception {
        String rawKey = "sx_live_readonly_002";
        String keyHash = jwtTokenService.sha256Hex(rawKey);
        RoleEntity viewerRole = new RoleEntity();
        viewerRole.setName("VIEWER");
        UserEntity owner = new UserEntity();
        setId(owner, 2L);
        owner.setUsername("dev2");
        owner.setRole(viewerRole);
        owner.setEnabled(true);
        OrganizationEntity org = new OrganizationEntity();
        setId(org, 6L);
        ApiKeyEntity apiKey = new ApiKeyEntity();
        setId(apiKey, 16L);
        apiKey.setOrganization(org);
        apiKey.setCreatedBy(owner);
        apiKey.setKeyPrefix("sx_live_ro");
        apiKey.setKeyHash(keyHash);
        apiKey.setScopes("READ");

        when(apiKeyRepository.findByKeyHash(keyHash)).thenReturn(Optional.of(apiKey));
        when(apiKeyRepository.save(any(ApiKeyEntity.class))).thenAnswer(inv -> inv.getArgument(0));
        when(assessmentService.createAssessment(eq("OTHER"), any(), any(SentinelUserPrincipal.class), any()))
                .thenThrow(new AccessDeniedException("API key lacks required scope: ASSESS_RUN"));

        mockMvc.perform(post("/api/v1/projects/OTHER/assessments")
                        .header("X-API-Key", rawKey)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"assetId\":1,\"mode\":\"BLACK_BOX\",\"categories\":[\"API_TESTING\"]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));
    }

    private static void setId(Object target, Long id) {
        try {
            Field field = target.getClass().getDeclaredField("id");
            field.setAccessible(true);
            field.set(target, id);
        } catch (ReflectiveOperationException ex) {
            throw new IllegalStateException(ex);
        }
    }
}

