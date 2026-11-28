package com.sentinelx.authentication;

import com.sentinelx.authentication.dto.AuthDtos.AddOrgMemberRequest;
import com.sentinelx.authentication.dto.AuthDtos.CreateOrganizationRequest;
import com.sentinelx.authentication.dto.AuthDtos.OrgMemberSummary;
import com.sentinelx.authentication.dto.AuthDtos.OrganizationSummary;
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
 * Exposes multi-tenant organization workspace and member management endpoints.
 */
@RestController
@RequestMapping("/api/v1/orgs")
public class OrganizationController {

    private final OrganizationService organizationService;

    public OrganizationController(OrganizationService organizationService) {
        this.organizationService = organizationService;
    }

    @GetMapping
    public ApiResponse<List<OrganizationSummary>> listOrganizations(
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(organizationService.listOrganizations(principal));
    }

    @PostMapping
    public ResponseEntity<ApiResponse<OrganizationSummary>> createOrganization(
            @Valid @RequestBody CreateOrganizationRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        OrganizationSummary created = organizationService.createOrganization(
                request, principal, servletRequest.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok(created));
    }

    @GetMapping("/{slug}")
    public ApiResponse<OrganizationSummary> getOrganization(
            @PathVariable String slug,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(organizationService.getOrganization(slug, principal));
    }

    @GetMapping("/{slug}/members")
    public ApiResponse<List<OrgMemberSummary>> listMembers(
            @PathVariable String slug,
            @AuthenticationPrincipal SentinelUserPrincipal principal) {
        return ApiResponse.ok(organizationService.listMembers(slug, principal));
    }

    @PostMapping("/{slug}/members")
    public ApiResponse<OrgMemberSummary> upsertMember(
            @PathVariable String slug,
            @Valid @RequestBody AddOrgMemberRequest request,
            @AuthenticationPrincipal SentinelUserPrincipal principal,
            HttpServletRequest servletRequest) {
        return ApiResponse.ok(organizationService.upsertMember(
                slug, request, principal, servletRequest.getRemoteAddr()));
    }
}

