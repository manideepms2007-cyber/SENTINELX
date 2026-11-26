package com.sentinelx;

import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.sentinelx.apigateway.CorrelationIdFilter;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class PlatformStatusControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void systemStatusReturnsActiveControlPlaneMetadataAndCorrelationId() throws Exception {
        mockMvc.perform(get("/api/v1/system/status")
                        .header(CorrelationIdFilter.HEADER_NAME, "phase1-smoke-check"))
                .andExpect(status().isOk())
                .andExpect(header().string(CorrelationIdFilter.HEADER_NAME, "phase1-smoke-check"))
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.correlationId").value("phase1-smoke-check"))
                .andExpect(jsonPath("$.data.platform").value("SENTINELX"))
                .andExpect(jsonPath("$.data.strictAllowlistEnabled").value(true));
    }

    @Test
    void registeredModulesReturnsAllFivePlatformModules() throws Exception {
        mockMvc.perform(get("/api/v1/system/modules"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data", hasSize(5)));
    }

    @Test
    void rolesEndpointReturnsFourCanonicalRoles() throws Exception {
        mockMvc.perform(get("/api/v1/system/roles"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data", hasSize(4)));
    }

    @Test
    void actuatorHealthReportsUp() throws Exception {
        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"));
    }

    @Test
    void unknownRouteReturnsStructuredNotFoundEnvelope() throws Exception {
        mockMvc.perform(get("/api/v1/nonexistent-endpoint"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.errorCode").value("NOT_FOUND"));
    }
}

