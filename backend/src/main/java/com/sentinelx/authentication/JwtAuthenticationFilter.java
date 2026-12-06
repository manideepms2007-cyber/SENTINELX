package com.sentinelx.authentication;

import com.sentinelx.persistence.entity.ApiKeyEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.redis.RedisStateService;
import com.sentinelx.persistence.repository.ApiKeyRepository;
import com.sentinelx.persistence.repository.UserRepository;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Instant;
import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Validates Bearer JWT access tokens or X-API-Key credentials and populates SecurityContext.
 */
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    public static final String API_KEY_HEADER = "X-API-Key";
    private static final String BEARER_PREFIX = "Bearer ";

    private final JwtTokenService jwtTokenService;
    private final RedisStateService redisStateService;
    private final UserRepository userRepository;
    private final ApiKeyRepository apiKeyRepository;
    private final AuthenticationEntryPoint authenticationEntryPoint;

    public JwtAuthenticationFilter(
            JwtTokenService jwtTokenService,
            RedisStateService redisStateService,
            UserRepository userRepository,
            AuthenticationEntryPoint authenticationEntryPoint) {
        this(jwtTokenService, redisStateService, userRepository, null, authenticationEntryPoint);
    }

    public JwtAuthenticationFilter(
            JwtTokenService jwtTokenService,
            RedisStateService redisStateService,
            UserRepository userRepository,
            ApiKeyRepository apiKeyRepository,
            AuthenticationEntryPoint authenticationEntryPoint) {
        this.jwtTokenService = jwtTokenService;
        this.redisStateService = redisStateService;
        this.userRepository = userRepository;
        this.apiKeyRepository = apiKeyRepository;
        this.authenticationEntryPoint = authenticationEntryPoint;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {
        String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);
        String apiKeyHeader = request.getHeader(API_KEY_HEADER);

        boolean hasBearer = authHeader != null && authHeader.startsWith(BEARER_PREFIX);
        boolean hasApiKey = apiKeyHeader != null && !apiKeyHeader.isBlank();
        if (!hasBearer && !hasApiKey) {
            filterChain.doFilter(request, response);
            return;
        }

        try {
            SentinelUserPrincipal principal = hasBearer
                    ? authenticateBearer(authHeader.substring(BEARER_PREFIX.length()).trim())
                    : authenticateApiKey(apiKeyHeader.trim());

            UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken(
                    principal, null, principal.getAuthorities());
            auth.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
            SecurityContextHolder.getContext().setAuthentication(auth);
        } catch (AuthenticationException ex) {
            SecurityContextHolder.clearContext();
            authenticationEntryPoint.commence(request, response, ex);
            return;
        }

        filterChain.doFilter(request, response);
    }

    private SentinelUserPrincipal authenticateBearer(String token) {
        JwtTokenService.VerifiedClaims claims = jwtTokenService.parseAndVerifyAccessToken(token);
        if (redisStateService.isAccessTokenRevoked(claims.jti())) {
            throw new BadCredentialsException("JWT token has been revoked");
        }
        Optional<UserEntity> found = userRepository.findByUsername(claims.username());
        UserEntity user = found.orElseThrow(() -> new BadCredentialsException("User account no longer exists"));
        assertUserActive(user);

        RoleType activeRole = RoleType.valueOf(user.getRole().getName());
        return new SentinelUserPrincipal(
                user.getId(),
                user.getUsername(),
                activeRole,
                user.isEnabled(),
                true);
    }

    private SentinelUserPrincipal authenticateApiKey(String rawKey) {
        if (apiKeyRepository == null) {
            throw new BadCredentialsException("API key authentication is unavailable");
        }
        String keyHash = jwtTokenService.sha256Hex(rawKey);
        ApiKeyEntity apiKey = apiKeyRepository.findByKeyHash(keyHash)
                .orElseThrow(() -> new BadCredentialsException("Invalid API key"));
        Instant now = Instant.now();
        if (apiKey.isRevoked() || apiKey.isExpired(now)) {
            throw new BadCredentialsException("API key is revoked or expired");
        }

        UserEntity owner = apiKey.getCreatedBy();
        if (owner == null) {
            throw new BadCredentialsException("API key has no active owner");
        }
        assertUserActive(owner);
        if (apiKey.getLastUsedAt() == null || apiKey.getLastUsedAt().isBefore(now.minusSeconds(60))) {
            apiKey.setLastUsedAt(now);
            apiKeyRepository.save(apiKey);
        }

        RoleType ownerRole = RoleType.valueOf(owner.getRole().getName());
        Long projectId = apiKey.getProject() != null ? apiKey.getProject().getId() : null;
        Set<String> scopes = parseScopes(apiKey.getScopes());
        return new SentinelUserPrincipal(
                owner.getId(),
                owner.getUsername(),
                ownerRole,
                owner.isEnabled(),
                true,
                apiKey.getId(),
                apiKey.getOrganization().getId(),
                projectId,
                scopes);
    }

    private static Set<String> parseScopes(String rawScopes) {
        if (rawScopes == null || rawScopes.isBlank()) {
            return Set.of();
        }
        return Arrays.stream(rawScopes.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
    }

    private static void assertUserActive(UserEntity user) {
        if (!user.isEnabled()) {
            throw new BadCredentialsException("User account is disabled");
        }
        boolean locked = user.getLockedUntil() != null && user.getLockedUntil().isAfter(Instant.now());
        if (locked) {
            throw new BadCredentialsException("User account is temporarily locked");
        }
    }
}
