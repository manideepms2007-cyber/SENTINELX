package com.sentinelx;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sentinelx.authentication.AuditService;
import com.sentinelx.authentication.AuthProperties;
import com.sentinelx.authentication.AuthService;
import com.sentinelx.authentication.JwtAuthenticationFilter;
import com.sentinelx.authentication.JwtTokenService;
import com.sentinelx.authentication.RoleType;
import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.authentication.TenantAccessService;
import com.sentinelx.core.ProductionSecurityValidator;
import com.sentinelx.persistence.entity.ApiKeyEntity;
import com.sentinelx.persistence.entity.RefreshTokenEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.redis.RedisStateService;
import com.sentinelx.persistence.repository.ApiKeyRepository;
import com.sentinelx.persistence.repository.RefreshTokenRepository;
import com.sentinelx.persistence.repository.RoleRepository;
import com.sentinelx.persistence.repository.UserRepository;
import jakarta.servlet.FilterChain;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.web.AuthenticationEntryPoint;

class Phase55SecurityHardeningUnitTest {

    @Test
    void productionValidatorRejectsDefaultSecretsInProductionAndAllowsDevelopment() {
        ProductionSecurityValidator devValidator = new ProductionSecurityValidator(
                "development",
                "sentinelx-local-dev-only-jwt-secret-key-min-32-chars",
                "sentinelx-local-worker-dev-token",
                "sentinelx_dev_pass",
                "sentinelx_redis_pass",
                "sentinelx_neo4j_pass");
        assertDoesNotThrow(devValidator::validateOnStartup);

        ProductionSecurityValidator insecureProd = new ProductionSecurityValidator(
                "production",
                "sentinelx-local-dev-only-jwt-secret-key-min-32-chars",
                "CHANGE_ME_LOCAL_WORKER_SHARED_TOKEN",
                "sentinelx_dev_pass",
                "prod_redis_ok_123",
                "prod_neo4j_ok_123");
        IllegalStateException ex = assertThrows(IllegalStateException.class, insecureProd::validateOnStartup);
        assertTrue(ex.getMessage().contains("JWT_SECRET"));
        assertTrue(ex.getMessage().contains("SENTINELX_WORKER_SHARED_TOKEN"));
        assertTrue(ex.getMessage().contains("POSTGRES_PASSWORD"));

        ProductionSecurityValidator validProd = new ProductionSecurityValidator(
                "production",
                "prod-jwt-secret-32chars-minimum-validated-2026!",
                "prod-worker-shared-token-secure-2026",
                "prod-postgres-pass-secure-2026",
                "prod-redis-pass-secure-2026",
                "prod-neo4j-pass-secure-2026");
        assertDoesNotThrow(validProd::validateOnStartup);
    }

    @Test
    @SuppressWarnings("unchecked")
    void redisRevocationUsesInMemoryFallbackAndConfigurableFailClosedMode() {
        StringRedisTemplate redisTemplate = mock(StringRedisTemplate.class);
        ValueOperations<String, String> ops = mock(ValueOperations.class);
        when(redisTemplate.opsForValue()).thenReturn(ops);

        RedisStateService service = new RedisStateService(redisTemplate, true);
        when(redisTemplate.hasKey(anyString()))
                .thenThrow(new RedisConnectionFailureException("Redis down"));

        service.revokeAccessToken("jti-local-fallback", Duration.ofMinutes(5));
        assertTrue(service.isAccessTokenRevoked("jti-local-fallback"));
        assertTrue(service.isAccessTokenRevoked("jti-unseen-while-down"));
    }

    @Test
    void apiKeyWithNullOwnerReturns401InsteadOfNullPointer() throws Exception {
        AuthProperties props = new AuthProperties();
        props.getJwt().setSecret("sentinelx-unit-test-jwt-secret-key-at-least-32-bytes");
        JwtTokenService jwt = new JwtTokenService(props, new ObjectMapper());
        RedisStateService redis = mock(RedisStateService.class);
        UserRepository userRepo = mock(UserRepository.class);
        ApiKeyRepository apiKeyRepo = mock(ApiKeyRepository.class);
        AuthenticationEntryPoint entryPoint = mock(AuthenticationEntryPoint.class);

        ApiKeyEntity orphanKey = new ApiKeyEntity();
        orphanKey.setKeyHash(jwt.sha256Hex("sx_live_orphan_key"));
        orphanKey.setCreatedBy(null);
        when(apiKeyRepo.findByKeyHash(jwt.sha256Hex("sx_live_orphan_key")))
                .thenReturn(Optional.of(orphanKey));

        JwtAuthenticationFilter filter = new JwtAuthenticationFilter(
                jwt, redis, userRepo, apiKeyRepo, entryPoint);
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/projects");
        req.addHeader(JwtAuthenticationFilter.API_KEY_HEADER, "sx_live_orphan_key");
        MockHttpServletResponse resp = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);

        filter.doFilter(req, resp, chain);
        verify(entryPoint).commence(any(), any(), any());
    }

    @Test
    void logoutRejectsRevokingAnotherUsersRefreshToken() {
        UserRepository userRepo = mock(UserRepository.class);
        RoleRepository roleRepo = mock(RoleRepository.class);
        RefreshTokenRepository refreshRepo = mock(RefreshTokenRepository.class);
        RedisStateService redis = mock(RedisStateService.class);
        AuditService audit = mock(AuditService.class);
        TenantAccessService tenantAccess = mock(TenantAccessService.class);
        AuthProperties props = new AuthProperties();
        props.getJwt().setSecret("sentinelx-unit-test-jwt-secret-key-at-least-32-bytes");
        JwtTokenService jwt = new JwtTokenService(props, new ObjectMapper());

        AuthService authService = new AuthService(
                userRepo, roleRepo, refreshRepo, new BCryptPasswordEncoder(),
                jwt, redis, audit, props, tenantAccess);

        UserEntity otherUser = new UserEntity();
        otherUser.setUsername("victim");
        try {
            var field = UserEntity.class.getDeclaredField("id");
            field.setAccessible(true);
            field.set(otherUser, 999L);
        } catch (ReflectiveOperationException ex) {
            throw new IllegalStateException(ex);
        }
        RefreshTokenEntity victimToken = new RefreshTokenEntity();
        victimToken.setUser(otherUser);
        victimToken.setExpiresAt(Instant.now().plusSeconds(3600));
        when(refreshRepo.findByTokenHash(jwt.sha256Hex("victim-refresh")))
                .thenReturn(Optional.of(victimToken));

        SentinelUserPrincipal attacker = new SentinelUserPrincipal(
                10L, "attacker", RoleType.VIEWER, true, true);
        assertThrows(AccessDeniedException.class,
                () -> authService.logout(null, "victim-refresh", attacker, "127.0.0.1"));
        assertEquals(null, victimToken.getRevokedAt());
    }
}
