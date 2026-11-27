package com.sentinelx.authentication;

import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.redis.RedisStateService;
import com.sentinelx.persistence.repository.UserRepository;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Instant;
import java.util.Optional;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Validates Bearer JWT access tokens, checks Redis revocation state, and populates SecurityContext.
 */
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private static final String BEARER_PREFIX = "Bearer ";

    private final JwtTokenService jwtTokenService;
    private final RedisStateService redisStateService;
    private final UserRepository userRepository;
    private final AuthenticationEntryPoint authenticationEntryPoint;

    public JwtAuthenticationFilter(
            JwtTokenService jwtTokenService,
            RedisStateService redisStateService,
            UserRepository userRepository,
            AuthenticationEntryPoint authenticationEntryPoint) {
        this.jwtTokenService = jwtTokenService;
        this.redisStateService = redisStateService;
        this.userRepository = userRepository;
        this.authenticationEntryPoint = authenticationEntryPoint;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {
        String header = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (header == null || !header.startsWith(BEARER_PREFIX)) {
            filterChain.doFilter(request, response);
            return;
        }

        String token = header.substring(BEARER_PREFIX.length()).trim();
        try {
            JwtTokenService.VerifiedClaims claims = jwtTokenService.parseAndVerifyAccessToken(token);
            if (redisStateService.isAccessTokenRevoked(claims.jti())) {
                throw new BadCredentialsException("JWT token has been revoked");
            }
            Optional<UserEntity> found = userRepository.findByUsername(claims.username());
            UserEntity user = found.orElseThrow(() -> new BadCredentialsException("User account no longer exists"));
            if (!user.isEnabled()) {
                throw new BadCredentialsException("User account is disabled");
            }
            boolean locked = user.getLockedUntil() != null && user.getLockedUntil().isAfter(Instant.now());
            if (locked) {
                throw new BadCredentialsException("User account is temporarily locked");
            }

            RoleType activeRole = RoleType.valueOf(user.getRole().getName());
            SentinelUserPrincipal principal = new SentinelUserPrincipal(
                    user.getId(),
                    user.getUsername(),
                    activeRole,
                    user.isEnabled(),
                    true);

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
}
