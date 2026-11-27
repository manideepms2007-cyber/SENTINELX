package com.sentinelx;

import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.sentinelx.apigateway.CorrelationIdFilter;
import com.sentinelx.orchestration.PlatformStatusController;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(PlatformStatusController.class)
@Import(CorrelationIdFilter.class)
class PlatformStatusControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void systemStatusReturnsActiveControlPlaneMetadataAndCorrelationId() throws Exception {
        mockMvc.perform(get("/api/v1/system/status")
                        .header(CorrelationIdFilter.HEADER_NAME, "phase2-smoke-check"))
                .andExpect(status().isOk())
                .andExpect(header().string(CorrelationIdFilter.HEADER_NAME, "phase2-smoke-check"))
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.correlationId").value("phase2-smoke-check"))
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
    void unknownRouteReturnsStructuredNotFoundEnvelope() throws Exception {
        mockMvc.perform(get("/api/v1/nonexistent-endpoint"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.errorCode").value("NOT_FOUND"));
    }
}
