package com.sentinelx.authentication;

import com.sentinelx.authentication.dto.AuthDtos.AdminCreateUserRequest;
import com.sentinelx.authentication.dto.AuthDtos.AuthResponse;
import com.sentinelx.authentication.dto.AuthDtos.LoginRequest;
import com.sentinelx.authentication.dto.AuthDtos.RegisterRequest;
import com.sentinelx.authentication.dto.AuthDtos.UserSummary;
import com.sentinelx.common.ConflictException;
import com.sentinelx.common.ResourceNotFoundException;
import com.sentinelx.persistence.entity.RefreshTokenEntity;
import com.sentinelx.persistence.entity.RoleEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.redis.RedisStateService;
import com.sentinelx.persistence.repository.RefreshTokenRepository;
import com.sentinelx.persistence.repository.RoleRepository;
import com.sentinelx.persistence.repository.UserRepository;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Coordinates user authentication, bootstrap/admin registration, refresh token rotation,
 * account lockouts, and RBAC account lifecycle.
 */
@Service
public class AuthService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtTokenService jwtTokenService;
    private final RedisStateService redisStateService;
    private final AuditService auditService;
    private final AuthProperties authProperties;
    private final TenantAccessService tenantAccessService;

    public AuthService(
            UserRepository userRepository,
            RoleRepository roleRepository,
            RefreshTokenRepository refreshTokenRepository,
            PasswordEncoder passwordEncoder,
            JwtTokenService jwtTokenService,
            RedisStateService redisStateService,
            AuditService auditService,
            AuthProperties authProperties) {
        this(
                userRepository,
                roleRepository,
                refreshTokenRepository,
                passwordEncoder,
                jwtTokenService,
                redisStateService,
                auditService,
                authProperties,
                null);
    }

    @Autowired
    public AuthService(
            UserRepository userRepository,
            RoleRepository roleRepository,
            RefreshTokenRepository refreshTokenRepository,
            PasswordEncoder passwordEncoder,
            JwtTokenService jwtTokenService,
            RedisStateService redisStateService,
            AuditService auditService,
            AuthProperties authProperties,
            TenantAccessService tenantAccessService) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtTokenService = jwtTokenService;
        this.redisStateService = redisStateService;
        this.auditService = auditService;
        this.authProperties = authProperties;
        this.tenantAccessService = tenantAccessService;
    }

    private static final Object BOOTSTRAP_ADMIN_LOCK = new Object();

    @Transactional
    public AuthResponse register(RegisterRequest request, String ipAddress) {
        UserEntity saved;
        RoleType assignedRole;
        synchronized (BOOTSTRAP_ADMIN_LOCK) {
            assignedRole = userRepository.count() == 0 ? RoleType.ADMINISTRATOR : RoleType.VIEWER;
            saved = createUserAccount(
                    request.username(),
                    request.email(),
                    request.password(),
                    request.fullName(),
                    assignedRole);
        }
        if (tenantAccessService != null) {
            tenantAccessService.ensurePersonalOrganization(saved);
        }

        auditService.record(
                saved,
                saved.getUsername(),
                "AUTH_REGISTER",
                "USER",
                String.valueOf(saved.getId()),
                "SUCCESS",
                ipAddress,
                Map.of("role", assignedRole.name(), "bootstrap", assignedRole == RoleType.ADMINISTRATOR));

        return issueSessionTokens(saved, ipAddress, null);
    }

    @Transactional(noRollbackFor = AuthenticationException.class)
    public AuthResponse login(LoginRequest request, String ipAddress) {
        String normalizedUsername = request.username().trim().toLowerCase(Locale.ROOT);
        UserEntity user = userRepository.findByUsername(normalizedUsername).orElse(null);
        if (user == null) {
            auditService.recordGuaranteed(
                    null, normalizedUsername, "AUTH_LOGIN", "USER", null,
                    "FAILURE", ipAddress, Map.of("reason", "UNKNOWN_USERNAME"));
            throw new BadCredentialsException("Invalid username or password");
        }

        if (!user.isEnabled()) {
            auditService.recordGuaranteed(
                    user, user.getUsername(), "AUTH_LOGIN", "USER", String.valueOf(user.getId()),
                    "DENIED", ipAddress, Map.of("reason", "ACCOUNT_DISABLED"));
            throw new DisabledException("Account is disabled");
        }

        Instant now = Instant.now();
        if (user.getLockedUntil() != null && user.getLockedUntil().isAfter(now)) {
            auditService.recordGuaranteed(
                    user, user.getUsername(), "AUTH_LOGIN", "USER", String.valueOf(user.getId()),
                    "DENIED", ipAddress, Map.of("reason", "ACCOUNT_LOCKED",
                            "lockedUntil", user.getLockedUntil().toString()));
            throw new LockedException("Account is temporarily locked due to repeated failed attempts");
        }

        if (!passwordEncoder.matches(request.password(), user.getPasswordHash())) {
            recordFailedLoginAttempt(user, now, ipAddress);
            throw new BadCredentialsException("Invalid username or password");
        }

        user.setFailedLoginAttempts(0);
        user.setLockedUntil(null);
        userRepository.save(user);

        auditService.record(
                user, user.getUsername(), "AUTH_LOGIN", "USER", String.valueOf(user.getId()),
                "SUCCESS", ipAddress, Map.of("role", user.getRole().getName()));
        return issueSessionTokens(user, ipAddress, null);
    }

    @Transactional(noRollbackFor = AuthenticationException.class)
    public AuthResponse refresh(String rawRefreshToken, String ipAddress) {
        String tokenHash = jwtTokenService.sha256Hex(rawRefreshToken.trim());
        RefreshTokenEntity existing = refreshTokenRepository.findByTokenHash(tokenHash).orElse(null);
        if (existing == null) {
            auditService.recordGuaranteed(
                    null, "anonymous", "AUTH_REFRESH", "REFRESH_TOKEN", null,
                    "FAILURE", ipAddress, Map.of("reason", "UNKNOWN_TOKEN"));
            throw new BadCredentialsException("Invalid refresh token");
        }

        UserEntity user = existing.getUser();
        Instant now = Instant.now();
        if (existing.isRevoked()) {
            // Possible token theft/replay: revoke all active sessions for the owner immediately.
            refreshTokenRepository.revokeAllActiveByUserId(user.getId(), now);
            auditService.recordGuaranteed(
                    user, user.getUsername(), "AUTH_REFRESH_REUSE", "REFRESH_TOKEN", existing.getJti(),
                    "DENIED", ipAddress, Map.of("action", "REVOKED_ALL_USER_REFRESH_TOKENS"));
            throw new BadCredentialsException("Refresh token was already used or revoked");
        }

        if (existing.isExpired(now)) {
            existing.setRevokedAt(now);
            refreshTokenRepository.save(existing);
            auditService.recordGuaranteed(
                    user, user.getUsername(), "AUTH_REFRESH", "REFRESH_TOKEN", existing.getJti(),
                    "FAILURE", ipAddress, Map.of("reason", "EXPIRED"));
            throw new BadCredentialsException("Refresh token has expired");
        }

        if (!user.isEnabled() || (user.getLockedUntil() != null && user.getLockedUntil().isAfter(now))) {
            throw new BadCredentialsException("User account is disabled or locked");
        }

        AuthResponse rotated = issueSessionTokens(user, ipAddress, existing);
        auditService.record(
                user, user.getUsername(), "AUTH_REFRESH", "REFRESH_TOKEN", existing.getJti(),
                "SUCCESS", ipAddress, Map.of("role", user.getRole().getName()));
        return rotated;
    }

    @Transactional
    public void logout(String bearerHeader, String rawRefreshToken, SentinelUserPrincipal principal, String ipAddress) {
        Instant now = Instant.now();
        if (bearerHeader != null && bearerHeader.startsWith("Bearer ")) {
            try {
                String accessToken = bearerHeader.substring("Bearer ".length()).trim();
                JwtTokenService.VerifiedClaims claims = jwtTokenService.parseAndVerifyAccessToken(accessToken);
                redisStateService.revokeAccessToken(claims.jti(), jwtTokenService.remainingTtl(claims.expiresAt()));
            } catch (AuthenticationException ignored) {
                // Access token may already be expired; continue revoking refresh token cleanly.
            }
        }
        if (rawRefreshToken != null && !rawRefreshToken.isBlank()) {
            refreshTokenRepository.findByTokenHash(jwtTokenService.sha256Hex(rawRefreshToken.trim()))
                    .ifPresent(token -> {
                        if (principal != null && token.getUser() != null
                                && !token.getUser().getId().equals(principal.getUserId())) {
                            throw new org.springframework.security.access.AccessDeniedException(
                                    "Refresh token does not belong to authenticated user");
                        }
                        if (!token.isRevoked()) {
                            token.setRevokedAt(now);
                            refreshTokenRepository.save(token);
                        }
                    });
        }
        UserEntity actor = userRepository.findByUsername(principal.getUsername()).orElse(null);
        auditService.record(
                actor, principal.getUsername(), "AUTH_LOGOUT", "USER", String.valueOf(principal.getUserId()),
                "SUCCESS", ipAddress, Map.of());
    }

    @Transactional(readOnly = true)
    public UserSummary getCurrentUser(SentinelUserPrincipal principal) {
        UserEntity user = userRepository.findById(principal.getUserId())
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
        return toSummary(user);
    }

    @Transactional(readOnly = true)
    public List<UserSummary> listAllUsers() {
        return userRepository.findAll().stream()
                .map(AuthService::toSummary)
                .toList();
    }

    @Transactional
    public UserSummary createUserByAdmin(
            AdminCreateUserRequest request,
            SentinelUserPrincipal admin,
            String ipAddress) {
        UserEntity saved = createUserAccount(
                request.username(),
                request.email(),
                request.password(),
                request.fullName(),
                request.role());
        if (tenantAccessService != null && request.role() != RoleType.VIEWER) {
            tenantAccessService.ensurePersonalOrganization(saved);
        }
        UserEntity actor = userRepository.findById(admin.getUserId()).orElse(null);
        auditService.record(
                actor, admin.getUsername(), "ADMIN_USER_CREATE", "USER", String.valueOf(saved.getId()),
                "SUCCESS", ipAddress, Map.of("createdUsername", saved.getUsername(),
                        "role", request.role().name()));
        return toSummary(saved);
    }

    @Transactional
    public UserSummary updateUserStatus(
            Long userId,
            boolean enabled,
            boolean unlock,
            SentinelUserPrincipal admin,
            String ipAddress) {
        UserEntity target = userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found: " + userId));
        if (target.getId().equals(admin.getUserId()) && !enabled) {
            throw new IllegalArgumentException("Administrator cannot disable their own active account");
        }
        target.setEnabled(enabled);
        if (unlock) {
            target.setFailedLoginAttempts(0);
            target.setLockedUntil(null);
        }
        if (!enabled) {
            refreshTokenRepository.revokeAllActiveByUserId(target.getId(), Instant.now());
        }
        UserEntity saved = userRepository.save(target);
        UserEntity actor = userRepository.findById(admin.getUserId()).orElse(null);
        auditService.record(
                actor, admin.getUsername(), "ADMIN_USER_STATUS_UPDATE", "USER", String.valueOf(userId),
                "SUCCESS", ipAddress, Map.of("enabled", enabled, "unlocked", unlock));
        return toSummary(saved);
    }

    @Transactional
    public UserSummary updateUserRole(
            Long userId,
            RoleType roleType,
            SentinelUserPrincipal admin,
            String ipAddress) {
        UserEntity target = userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found: " + userId));
        RoleEntity role = roleRepository.findByName(roleType.name())
                .orElseThrow(() -> new ResourceNotFoundException("Role not found: " + roleType.name()));
        target.setRole(role);
        UserEntity saved = userRepository.save(target);
        UserEntity actor = userRepository.findById(admin.getUserId()).orElse(null);
        auditService.record(
                actor, admin.getUsername(), "ADMIN_USER_ROLE_UPDATE", "USER", String.valueOf(userId),
                "SUCCESS", ipAddress, Map.of("newRole", roleType.name()));
        return toSummary(saved);
    }

    private UserEntity createUserAccount(
            String rawUsername,
            String rawEmail,
            String rawPassword,
            String fullName,
            RoleType roleType) {
        String username = rawUsername.trim().toLowerCase(Locale.ROOT);
        String email = rawEmail.trim().toLowerCase(Locale.ROOT);
        if (userRepository.findByUsername(username).isPresent()) {
            throw new ConflictException("Username already exists: " + username);
        }
        if (userRepository.findByEmail(email).isPresent()) {
            throw new ConflictException("Email already registered: " + email);
        }
        RoleEntity role = roleRepository.findByName(roleType.name())
                .orElseThrow(() -> new ResourceNotFoundException("Role not found: " + roleType.name()));

        UserEntity user = new UserEntity();
        user.setUsername(username);
        user.setEmail(email);
        user.setPasswordHash(passwordEncoder.encode(rawPassword));
        user.setFullName(fullName.trim());
        user.setRole(role);
        user.setEnabled(true);
        return userRepository.saveAndFlush(user);
    }

    private void recordFailedLoginAttempt(UserEntity user, Instant now, String ipAddress) {
        int nextAttempts = user.getFailedLoginAttempts() + 1;
        user.setFailedLoginAttempts(nextAttempts);
        boolean lockedNow = nextAttempts >= authProperties.getLockout().getMaxFailedAttempts();
        if (lockedNow) {
            user.setLockedUntil(now.plus(authProperties.getLockout().getDurationMinutes(), ChronoUnit.MINUTES));
        }
        userRepository.saveAndFlush(user);
        auditService.recordGuaranteed(
                user, user.getUsername(),
                lockedNow ? "AUTH_ACCOUNT_LOCKED" : "AUTH_LOGIN",
                "USER", String.valueOf(user.getId()),
                lockedNow ? "DENIED" : "FAILURE",
                ipAddress,
                Map.of("failedAttempts", nextAttempts, "locked", lockedNow));
    }

    private AuthResponse issueSessionTokens(UserEntity user, String ipAddress, RefreshTokenEntity priorToken) {
        RoleType role = RoleType.valueOf(user.getRole().getName());
        JwtTokenService.IssuedAccessToken access = jwtTokenService.issueAccessToken(
                user.getId(), user.getUsername(), role);

        String rawRefresh = jwtTokenService.generateOpaqueRefreshToken();
        String newJti = UUID.randomUUID().toString();
        Instant refreshExpiry = Instant.now().plusSeconds(authProperties.getJwt().getRefreshExpirationSeconds());

        if (priorToken != null) {
            priorToken.setRevokedAt(Instant.now());
            priorToken.setReplacedByJti(newJti);
            refreshTokenRepository.save(priorToken);
        }

        RefreshTokenEntity refreshEntity = new RefreshTokenEntity();
        refreshEntity.setUser(user);
        refreshEntity.setJti(newJti);
        refreshEntity.setTokenHash(jwtTokenService.sha256Hex(rawRefresh));
        refreshEntity.setExpiresAt(refreshExpiry);
        refreshEntity.setCreatedFromIp(ipAddress);
        refreshTokenRepository.save(refreshEntity);

        return new AuthResponse(
                "Bearer",
                access.token(),
                access.expiresAt(),
                rawRefresh,
                refreshExpiry,
                toSummary(user));
    }

    public static UserSummary toSummary(UserEntity user) {
        return new UserSummary(
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                user.getFullName(),
                RoleType.valueOf(user.getRole().getName()),
                user.isEnabled(),
                user.getFailedLoginAttempts(),
                user.getLockedUntil(),
                user.getCreatedAt());
    }
}
