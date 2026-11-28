package com.sentinelx.authentication;

import com.sentinelx.authentication.dto.AuthDtos.ApiKeyCreatedResponse;
import com.sentinelx.authentication.dto.AuthDtos.ApiKeySummary;
import com.sentinelx.authentication.dto.AuthDtos.CreateApiKeyRequest;
import com.sentinelx.common.ApiResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Exposes organization-scoped CI/CD API key creation, listing, and revocation endpoints.
 */
@RestController
@RequestMapping("/api/v1/orgs/{slug}/api-keys")
public class ApiKeyController {

    private final ApiKeyService apiKeyService;

    public ApiKeyController(ApiKeyService apiKeyService) {
        this.apiKeyService = apiKeyService;
    }

    @GetMapping
    public ApiResponse<List<ApiKeySummary>> listKeys(
            @PathVariable String slug,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(apiKeyService.listKeys(slug, principal));
    }

    @PostMapping
    public ResponseEntity<ApiResponse<ApiKeyCreatedResponse>> createKey(
            @PathVariable String slug,
            @Valid @RequestBody CreateApiKeyRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        ApiKeyCreatedResponse created = apiKeyService.createKey(
                slug, request, principal, servletRequest.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok(created));
    }

    @PostMapping("/{keyId}/revoke")
    public ApiResponse<ApiKeySummary> revokeKey(
            @PathVariable String slug,
            @PathVariable Long keyId,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(apiKeyService.revokeKey(
                slug, keyId, principal, servletRequest.getRemoteAddr()));
    }
}

