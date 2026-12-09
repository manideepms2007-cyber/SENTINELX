package com.sentinelx;

import static org.hamcrest.Matchers.hasSize;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.sentinelx.apigateway.CorrelationIdFilter;
import com.sentinelx.authentication.JwtTokenService;
import com.sentinelx.authentication.SecurityConfiguration;
import com.sentinelx.common.UpstreamServiceException;
import com.sentinelx.orchestration.PlatformStatusController;
import com.sentinelx.orchestration.SecurityEngineClient;
import com.sentinelx.persistence.redis.RedisStateService;
import com.sentinelx.persistence.repository.UserRepository;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(PlatformStatusController.class)
@Import({CorrelationIdFilter.class, SecurityConfiguration.class})
class PlatformStatusControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private JwtTokenService jwtTokenService;

    @MockitoBean
    private RedisStateService redisStateService;

    @MockitoBean
    private UserRepository userRepository;

    @MockitoBean
    private SecurityEngineClient securityEngineClient;

    @Test
    void systemStatusReturnsActiveControlPlaneMetadataAndCorrelationId() throws Exception {
        mockMvc.perform(get("/api/v1/system/status")
                        .header(CorrelationIdFilter.HEADER_NAME, "corr-smoke-check"))
                .andExpect(status().isOk())
                .andExpect(header().string(CorrelationIdFilter.HEADER_NAME, "corr-smoke-check"))
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.correlationId").value("corr-smoke-check"))
                .andExpect(jsonPath("$.data.platform").value("SENTINELX"))
                .andExpect(jsonPath("$.data.platformMode").value("ENTERPRISE_MULTI_TENANT"))
                .andExpect(jsonPath("$.data.strictAllowlistEnabled").value(true));
    }

    @Test
    void registeredModulesReflectRealWorkerStatusAndHonestUnavailableState() throws Exception {
        when(securityEngineClient.getWorkerEngines()).thenReturn(new SecurityEngineClient.WorkerEnginesResponse(
                "sentinelx-python-worker",
                "0.1.0",
                List.of(
                        new SecurityEngineClient.WorkerEngineDescriptor(
                                "vulnerability-scanner",
                                "BUILTIN_FALLBACK_ONLY",
                                "GA",
                                List.of("BUILTIN_AST_SAST", "BUILTIN_MANIFEST_SCA"),
                                Map.of()),
                        new SecurityEngineClient.WorkerEngineDescriptor(
                                "ai-engine",
                                "DETERMINISTIC_ONLY",
                                "GA",
                                List.of("STATIC_THREAT_ANALYSIS"),
                                Map.of()),
                        new SecurityEngineClient.WorkerEngineDescriptor(
                                "forensics-engine",
                                "INITIALIZED",
                                "PREVIEW",
                                List.of("SHA256_EVIDENCE"),
                                Map.of()))));

        mockMvc.perform(get("/api/v1/system/modules"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data", hasSize(5)))
                .andExpect(jsonPath("$.data[1].supportTier").value("GA"))
                .andExpect(jsonPath("$.data[2].status").value("BUILTIN_FALLBACK_ONLY"))
                .andExpect(jsonPath("$.data[3].id").value("ai-engine"))
                .andExpect(jsonPath("$.data[3].status").value("DETERMINISTIC_ONLY"));

        when(securityEngineClient.getWorkerEngines()).thenThrow(new UpstreamServiceException("Connection refused"));
        mockMvc.perform(get("/api/v1/system/modules"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data[2].status").value("UNAVAILABLE"))
                .andExpect(jsonPath("$.data[3].status").value("UNAVAILABLE"));
    }

    @Test
    void sandboxPolicyEndpointDelegatesLiveWorkerAndFailsHonestlyWhenDown() throws Exception {
        when(securityEngineClient.getSandboxPolicy()).thenReturn(new SecurityEngineClient.SandboxPolicyResponse(
                Map.of("user", "10001:10001", "network_mode", "none"),
                Map.of("user", "10001:10001", "network_mode", "sentinelx-lab-net"),
                false,
                false,
                false,
                false,
                List.of("infrastructure/docker/qa-runner.Dockerfile"),
                List.of()));

        mockMvc.perform(get("/api/v1/system/sandbox-policy"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.default_whitebox.user").value("10001:10001"))
                .andExpect(jsonPath("$.data.default_whitebox.network_mode").value("none"))
                .andExpect(jsonPath("$.data.docker_daemon_available").value(false));

        when(securityEngineClient.getSandboxPolicy()).thenThrow(new UpstreamServiceException("Worker down"));
        mockMvc.perform(get("/api/v1/system/sandbox-policy"))
                .andExpect(status().isBadGateway())
                .andExpect(jsonPath("$.errorCode").value("WORKER_UNAVAILABLE"));
    }

    @Test
    void rolesEndpointReturnsFourCanonicalRoles() throws Exception {
        mockMvc.perform(get("/api/v1/system/roles"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data", hasSize(4)));
    }

    @Test
    void unauthenticatedUnknownRouteReturnsUnauthorizedJsonEnvelope() throws Exception {
        mockMvc.perform(get("/api/v1/nonexistent-endpoint"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.errorCode").value("UNAUTHORIZED"));
    }

    @Test
    @WithMockUser(username = "viewer", roles = "VIEWER")
    void authenticatedUnknownRouteReturnsStructuredNotFoundEnvelope() throws Exception {
        mockMvc.perform(get("/api/v1/nonexistent-endpoint"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.errorCode").value("NOT_FOUND"));
    }
}
