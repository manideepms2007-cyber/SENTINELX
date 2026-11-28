package com.sentinelx.authentication;

import com.sentinelx.authentication.dto.AuthDtos.AddOrgMemberRequest;
import com.sentinelx.authentication.dto.AuthDtos.CreateOrganizationRequest;
import com.sentinelx.authentication.dto.AuthDtos.OrgMemberSummary;
import com.sentinelx.authentication.dto.AuthDtos.OrganizationSummary;
import com.sentinelx.common.ConflictException;
import com.sentinelx.common.ResourceNotFoundException;
import com.sentinelx.persistence.entity.OrganizationEntity;
import com.sentinelx.persistence.entity.OrganizationMemberEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.repository.OrganizationMemberRepository;
import com.sentinelx.persistence.repository.OrganizationRepository;
import com.sentinelx.persistence.repository.UserRepository;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Manages developer organizations/workspaces and tenant membership roles.
 */
@Service
public class OrganizationService {

    private final OrganizationRepository organizationRepository;
    private final OrganizationMemberRepository organizationMemberRepository;
    private final UserRepository userRepository;
    private final TenantAccessService tenantAccessService;
    private final AuditService auditService;

    public OrganizationService(
            OrganizationRepository organizationRepository,
            OrganizationMemberRepository organizationMemberRepository,
            UserRepository userRepository,
            TenantAccessService tenantAccessService,
            AuditService auditService) {
        this.organizationRepository = organizationRepository;
        this.organizationMemberRepository = organizationMemberRepository;
        this.userRepository = userRepository;
        this.tenantAccessService = tenantAccessService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public List<OrganizationSummary> listOrganizations(SentinelUserPrincipal principal) {
        if (principal.isApiKeyAuthenticated()) {
            OrganizationEntity scoped = organizationRepository.findById(principal.getScopedOrganizationId())
                    .orElseThrow(() -> new ResourceNotFoundException("Scoped organization not found"));
            return List.of(toSummary(scoped, "API_KEY"));
        }
        if (tenantAccessService.isGlobalAdminSession(principal)) {
            return organizationRepository.findAll().stream()
                    .map(org -> toSummary(org, tenantAccessService.findCallerOrgRole(org.getId(), principal)
                            .orElse("PLATFORM_ADMIN")))
                    .toList();
        }
        return organizationMemberRepository.findByUserId(principal.getUserId()).stream()
                .map(member -> toSummary(member.getOrganization(), member.getOrgRole()))
                .toList();
    }

    @Transactional(readOnly = true)
    public OrganizationSummary getOrganization(String slug, SentinelUserPrincipal principal) {
        OrganizationEntity org = tenantAccessService.findOrganizationOrThrow(slug);
        tenantAccessService.requireOrgRead(org, principal);
        String callerRole = principal.isApiKeyAuthenticated()
                ? "API_KEY"
                : tenantAccessService.findCallerOrgRole(org.getId(), principal).orElse("PLATFORM_ADMIN");
        return toSummary(org, callerRole);
    }

    @Transactional
    public OrganizationSummary createOrganization(
            CreateOrganizationRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        tenantAccessService.requireHumanSession(principal, "create organizations");
        String slug = request.slug().trim().toLowerCase(Locale.ROOT);
        if (organizationRepository.findBySlug(slug).isPresent()) {
            throw new ConflictException("Organization slug already exists: " + slug);
        }
        UserEntity owner = userRepository.findById(principal.getUserId())
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        OrganizationEntity org = new OrganizationEntity();
        org.setSlug(slug);
        org.setName(request.name().trim());
        org.setPlanTier(request.planTier() != null && !request.planTier().isBlank()
                ? request.planTier().trim().toUpperCase(Locale.ROOT)
                : "DEVELOPER");
        org.setOwner(owner);
        OrganizationEntity saved = organizationRepository.saveAndFlush(org);

        OrganizationMemberEntity member = new OrganizationMemberEntity();
        member.setOrganization(saved);
        member.setUser(owner);
        member.setOrgRole(TenantAccessService.ORG_ROLE_OWNER);
        organizationMemberRepository.saveAndFlush(member);

        auditService.record(
                owner,
                owner.getUsername(),
                "ORG_CREATE",
                "ORGANIZATION",
                String.valueOf(saved.getId()),
                "SUCCESS",
                ipAddress,
                Map.of("slug", saved.getSlug(), "planTier", saved.getPlanTier()));
        return toSummary(saved, TenantAccessService.ORG_ROLE_OWNER);
    }

    @Transactional(readOnly = true)
    public List<OrgMemberSummary> listMembers(String slug, SentinelUserPrincipal principal) {
        OrganizationEntity org = tenantAccessService.findOrganizationOrThrow(slug);
        tenantAccessService.requireOrgRead(org, principal);
        return organizationMemberRepository.findByOrganizationId(org.getId()).stream()
                .map(OrganizationService::toMemberSummary)
                .toList();
    }

    @Transactional
    public OrgMemberSummary upsertMember(
            String slug,
            AddOrgMemberRequest request,
            SentinelUserPrincipal principal,
            String ipAddress) {
        OrganizationEntity org = tenantAccessService.findOrganizationOrThrow(slug);
        tenantAccessService.requireOrgManage(org, principal);

        String targetUsername = request.username().trim().toLowerCase(Locale.ROOT);
        UserEntity targetUser = userRepository.findByUsername(targetUsername)
                .orElseThrow(() -> new ResourceNotFoundException("User not found: " + targetUsername));
        String normalizedRole = request.orgRole().trim().toUpperCase(Locale.ROOT);

        OrganizationMemberEntity member = organizationMemberRepository
                .findByOrganizationIdAndUserId(org.getId(), targetUser.getId())
                .orElseGet(() -> {
                    OrganizationMemberEntity created = new OrganizationMemberEntity();
                    created.setOrganization(org);
                    created.setUser(targetUser);
                    return created;
                });
        member.setOrgRole(normalizedRole);
        OrganizationMemberEntity saved = organizationMemberRepository.saveAndFlush(member);

        UserEntity actor = userRepository.findById(principal.getUserId()).orElse(null);
        auditService.record(
                actor,
                principal.getUsername(),
                "ORG_MEMBER_UPSERT",
                "ORGANIZATION",
                String.valueOf(org.getId()),
                "SUCCESS",
                ipAddress,
                Map.of("slug", org.getSlug(), "memberUsername", targetUser.getUsername(), "orgRole", normalizedRole));
        return toMemberSummary(saved);
    }

    public static OrganizationSummary toSummary(OrganizationEntity org, String callerRole) {
        return new OrganizationSummary(
                org.getId(),
                org.getSlug(),
                org.getName(),
                org.getPlanTier(),
                org.getOwner().getUsername(),
                callerRole,
                org.getCreatedAt());
    }

    public static OrgMemberSummary toMemberSummary(OrganizationMemberEntity member) {
        return new OrgMemberSummary(
                member.getId(),
                member.getUser().getUsername(),
                member.getUser().getEmail(),
                member.getUser().getFullName(),
                member.getOrgRole(),
                member.getJoinedAt());
    }
}

