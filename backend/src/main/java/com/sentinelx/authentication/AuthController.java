package com.sentinelx.authentication;

import com.sentinelx.authentication.dto.AuthDtos.AuthResponse;
import com.sentinelx.authentication.dto.AuthDtos.LoginRequest;
import com.sentinelx.authentication.dto.AuthDtos.LogoutRequest;
import com.sentinelx.authentication.dto.AuthDtos.RefreshRequest;
import com.sentinelx.authentication.dto.AuthDtos.RegisterRequest;
import com.sentinelx.authentication.dto.AuthDtos.UserSummary;
import com.sentinelx.common.ApiResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.Map;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Exposes JWT login, bootstrap/viewer registration, refresh token rotation, logout, and profile endpoints.
 */
@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/register")
    public ResponseEntity<ApiResponse<AuthResponse>> register(
            @Valid @RequestBody RegisterRequest request,
            HttpServletRequest servletRequest) {
        AuthResponse response = authService.register(request, servletRequest.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok(response));
    }

    @PostMapping("/login")
    public ApiResponse<AuthResponse> login(
            @Valid @RequestBody LoginRequest request,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(authService.login(request, servletRequest.getRemoteAddr()));
    }

    @PostMapping("/refresh")
    public ApiResponse<AuthResponse> refresh(
            @Valid @RequestBody RefreshRequest request,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(authService.refresh(request.refreshToken(), servletRequest.getRemoteAddr()));
    }

    @PostMapping("/logout")
    public ApiResponse<Map<String, Boolean>> logout(
            @RequestBody(required = false) LogoutRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        String refreshToken = request != null ? request.refreshToken() : null;
        authService.logout(
                servletRequest.getHeader(HttpHeaders.AUTHORIZATION),
                refreshToken,
                principal,
                servletRequest.getRemoteAddr());
        return ApiResponse.ok(Map.of("loggedOut", true));
    }

    @GetMapping("/me")
    public ApiResponse<UserSummary> currentUser(@AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(authService.getCurrentUser(principal));
    }
}
