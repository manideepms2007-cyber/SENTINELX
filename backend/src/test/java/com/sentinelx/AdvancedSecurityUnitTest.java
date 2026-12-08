package com.sentinelx;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;

import com.sentinelx.authentication.AuditService;
import com.sentinelx.authentication.TenantAccessService;
import com.sentinelx.common.ScopeViolationException;
import com.sentinelx.orchestration.TargetScopeService;
import com.sentinelx.persistence.repository.AssetRepository;
import com.sentinelx.persistence.repository.ProjectRepository;
import com.sentinelx.persistence.repository.UserRepository;
import org.junit.jupiter.api.Test;

class AdvancedSecurityUnitTest {

    @Test
    void targetScopeServiceBlocksCgnatUlaAndObfuscatedNumericHosts() {
        TargetScopeService service = new TargetScopeService(
                mock(AssetRepository.class),
                mock(ProjectRepository.class),
                mock(UserRepository.class),
                mock(AuditService.class),
                mock(TenantAccessService.class),
                true);

        assertThrows(ScopeViolationException.class,
                () -> service.validateCandidateTarget("http://100.64.0.10/status", "WEB_APP"));
        assertThrows(ScopeViolationException.class,
                () -> service.validateCandidateTarget("http://[fd12:3456:789a::1]/api", "REST_API"));
        assertThrows(ScopeViolationException.class,
                () -> service.validateCandidateTarget("http://0x7f000001/admin", "WEB_APP"));
        assertThrows(ScopeViolationException.class,
                () -> service.validateCandidateTarget("http://2130706433/admin", "REST_API"));
        assertDoesNotThrow(() -> service.validateCandidateTarget("http://127.0.0.1:3001", "WEB_APP"));
        assertDoesNotThrow(() -> service.validateCandidateTarget("https://staging.example.com/app", "WEB_APP"));
    }
}
