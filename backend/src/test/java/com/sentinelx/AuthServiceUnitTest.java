package com.sentinelx;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sentinelx.authentication.AuditService;
import com.sentinelx.authentication.AuthProperties;
import com.sentinelx.authentication.AuthService;
import com.sentinelx.authentication.JwtTokenService;
import com.sentinelx.authentication.RoleType;
import com.sentinelx.authentication.dto.AuthDtos.AuthResponse;
import com.sentinelx.authentication.dto.AuthDtos.RegisterRequest;
import com.sentinelx.persistence.entity.RoleEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.redis.RedisStateService;
import com.sentinelx.persistence.repository.RefreshTokenRepository;
import com.sentinelx.persistence.repository.RoleRepository;
import com.sentinelx.persistence.repository.UserRepository;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

class AuthServiceUnitTest {

    @Test
    void firstRegisteredUserBootstrapsAdministratorAndSubsequentGetsViewer() {
        UserRepository userRepo = mock(UserRepository.class);
        RoleRepository roleRepo = mock(RoleRepository.class);
        RefreshTokenRepository refreshRepo = mock(RefreshTokenRepository.class);
        RedisStateService redis = mock(RedisStateService.class);
        AuditService audit = mock(AuditService.class);

        RoleEntity adminRole = new RoleEntity();
        adminRole.setName("ADMINISTRATOR");
        adminRole.setDescription("Admin");

        RoleEntity viewerRole = new RoleEntity();
        viewerRole.setName("VIEWER");
        viewerRole.setDescription("Viewer");

        when(roleRepo.findByName("ADMINISTRATOR")).thenReturn(Optional.of(adminRole));
        when(roleRepo.findByName("VIEWER")).thenReturn(Optional.of(viewerRole));
        when(userRepo.findByUsername(any())).thenReturn(Optional.empty());
        when(userRepo.findByEmail(any())).thenReturn(Optional.empty());
        when(userRepo.saveAndFlush(any(UserEntity.class))).thenAnswer(inv -> inv.getArgument(0));
        when(refreshRepo.save(any())).thenAnswer(inv -> inv.getArgument(0));

        AuthProperties props = new AuthProperties();
        props.getJwt().setSecret("sentinelx-unit-test-jwt-secret-key-at-least-32-bytes");
        AuthService authService = new AuthService(
                userRepo,
                roleRepo,
                refreshRepo,
                new BCryptPasswordEncoder(),
                new JwtTokenService(props, new ObjectMapper()),
                redis,
                audit,
                props);

        when(userRepo.count()).thenReturn(0L);
        AuthResponse first = authService.register(
                new RegisterRequest("firstadmin", "first@sentinelx.local", "StrongPass!2026", "First Admin"),
                "127.0.0.1");
        assertEquals(RoleType.ADMINISTRATOR, first.user().role());

        when(userRepo.count()).thenReturn(1L);
        AuthResponse second = authService.register(
                new RegisterRequest("seconduser", "second@sentinelx.local", "StrongPass!2026", "Second User"),
                "127.0.0.1");
        assertEquals(RoleType.VIEWER, second.user().role());
    }
}
