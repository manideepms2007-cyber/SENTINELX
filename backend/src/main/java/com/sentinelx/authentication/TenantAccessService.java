package com.sentinelx.authentication;

import com.sentinelx.common.ResourceNotFoundException;
import com.sentinelx.persistence.entity.OrganizationEntity;
import com.sentinelx.persistence.entity.OrganizationMemberEntity;
import com.sentinelx.persistence.entity.ProjectEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.repository.OrganizationMemberRepository;
import com.sentinelx.persistence.repository.OrganizationRepository;
import com.sentinelx.persistence.repository.UserRepository;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Enforces multi-tenant organization isolation, two-layer RBAC, and API key scoping.
 */
@Service
public class TenantAccessService {

    public static final String ORG_ROLE_OWNER = "OWNER";
    public static final String ORG_ROLE_ADMIN = "ADMIN";
    public static final String ORG_ROLE_DEVELOPER = "DEVELOPER";
    public static final String ORG_ROLE_VIEWER = "VIEWER";

    private static final Set<String> WRITE_ORG_ROLES = Set.of(ORG_ROLE_OWNER, ORG_ROLE_ADMIN, ORG_ROLE_DEVELOPER);
    private static final Set<String> MANAGE_ORG_ROLES = Set.of(ORG_ROLE_OWNER, ORG_ROLE_ADMIN);
    private static final Set<RoleType> LEGACY_INTERNAL_WRITE_ROLES = Set.of(
            RoleType.ADMINISTRATOR, RoleType.SECURITY_ANALYST, RoleType.QA_ENGINEER);

    private final OrganizationRepository organizationRepository;
    private final OrganizationMemberRepository organizationMemberRepository;
    private final UserRepository userRepository;

    public TenantAccessService(
            OrganizationRepository organizationRepository,
            OrganizationMemberRepository organizationMemberRepository,
            UserRepository userRepository) {
        this.organizationRepository = organizationRepository;
        this.organizationMemberRepository = organizationMemberRepository;
        this.userRepository = userRepository;
    }

    @Transactional
    public OrganizationEntity ensurePersonalOrganization(UserEntity user) {
        List<OrganizationMemberEntity> existing = organizationMemberRepository.findByUserId(user.getId());
        if (!existing.isEmpty()) {
            return existing.getFirst().getOrganization();
        }

        String baseSlug = buildUniqueSlug("ws-" + user.getUsername());
        OrganizationEntity org = new OrganizationEntity();
        org.setSlug(baseSlug);
        org.setName(user.getFullName() + " Workspace");
        org.setPlanTier("DEVELOPER");
        org.setOwner(user);
        OrganizationEntity savedOrg = organizationRepository.saveAndFlush(org);

        OrganizationMemberEntity ownerMember = new OrganizationMemberEntity();
        ownerMember.setOrganization(savedOrg);
        ownerMember.setUser(user);
        ownerMember.setOrgRole(ORG_ROLE_OWNER);
        organizationMemberRepository.saveAndFlush(ownerMember);
        return savedOrg;
    }

    public OrganizationEntity findOrganizationOrThrow(String slug) {
        String normalized = slug.trim().toLowerCase(Locale.ROOT);
        return organizationRepository.findBySlug(normalized)
                .orElseThrow(() -> new ResourceNotFoundException("Organization not found: " + normalized));
    }

    public void requireHumanSession(SentinelUserPrincipal principal, String operation) {
        if (principal == null || principal.isApiKeyAuthenticated()) {
            throw new AccessDeniedException("API key credentials are not permitted to " + operation);
        }
    }

    @Transactional
    public OrganizationEntity resolveOrganizationForProjectCreate(
            SentinelUserPrincipal principal,
            String requestedOrgSlug) {
        if (principal == null) {
            throw new AccessDeniedException("Authentication required");
        }
        if (principal.isApiKeyAuthenticated()) {
            if (!principal.hasApiKeyScope("SCOPE_WRITE")) {
                throw new AccessDeniedException("API key lacks SCOPE_WRITE permission");
            }
            if (principal.getScopedProjectId() != null) {
                throw new AccessDeniedException("Project-scoped API keys cannot create new projects");
            }
            OrganizationEntity org = organizationRepository.findById(principal.getScopedOrganizationId())
                    .orElseThrow(() -> new ResourceNotFoundException("Scoped organization not found"));
            if (requestedOrgSlug != null && !requestedOrgSlug.isBlank()
                    && !org.getSlug().equalsIgnoreCase(requestedOrgSlug.trim())) {
                throw new AccessDeniedException("API key cannot create projects in another organization");
            }
            return org;
        }

        if (requestedOrgSlug != null && !requestedOrgSlug.isBlank()) {
            OrganizationEntity org = findOrganizationOrThrow(requestedOrgSlug);
            requireOrgWrite(org, principal);
            return org;
        }

        List<OrganizationMemberEntity> memberships = organizationMemberRepository.findByUserId(principal.getUserId());
        Optional<OrganizationMemberEntity> writable = memberships.stream()
                .filter(member -> WRITE_ORG_ROLES.contains(member.getOrgRole()))
                .findFirst();
        if (writable.isPresent()) {
            return writable.get().getOrganization();
        }
        if (memberships.isEmpty() && principal.getRole() != RoleType.VIEWER) {
            UserEntity user = userRepository.findById(principal.getUserId())
                    .orElseThrow(() -> new ResourceNotFoundException("User not found"));
            return ensurePersonalOrganization(user);
        }
        throw new AccessDeniedException("Organization OWNER, ADMIN, or DEVELOPER role required to create projects");
    }

    public List<Long> resolveReadableOrganizationIds(SentinelUserPrincipal principal) {
        if (principal.isApiKeyAuthenticated()) {
            return principal.getScopedOrganizationId() != null
                    ? List.of(principal.getScopedOrganizationId())
                    : List.of();
        }
        return organizationMemberRepository.findByUserId(principal.getUserId()).stream()
                .map(member -> member.getOrganization().getId())
                .distinct()
                .toList();
    }

    public boolean isGlobalAdminSession(SentinelUserPrincipal principal) {
        return principal != null && !principal.isApiKeyAuthenticated() && principal.getRole() == RoleType.ADMINISTRATOR;
    }

    public void requireOrgRead(OrganizationEntity org, SentinelUserPrincipal principal) {
        enforceOrgAccess(org, principal, Set.of(ORG_ROLE_OWNER, ORG_ROLE_ADMIN, ORG_ROLE_DEVELOPER, ORG_ROLE_VIEWER), "READ");
    }

    public void requireOrgWrite(OrganizationEntity org, SentinelUserPrincipal principal) {
        enforceOrgAccess(org, principal, WRITE_ORG_ROLES, "SCOPE_WRITE");
    }

    public void requireOrgManage(OrganizationEntity org, SentinelUserPrincipal principal) {
        requireHumanSession(principal, "manage organization members or API keys");
        enforceOrgAccess(org, principal, MANAGE_ORG_ROLES, null);
    }

    public void requireProjectRead(ProjectEntity project, SentinelUserPrincipal principal) {
        enforceProjectAccess(project, principal, false, "READ");
    }

    public void requireProjectWrite(ProjectEntity project, SentinelUserPrincipal principal) {
        enforceProjectAccess(project, principal, true, "SCOPE_WRITE");
    }

    public void requireProjectAssess(ProjectEntity project, SentinelUserPrincipal principal) {
        enforceProjectAccess(project, principal, true, "ASSESS_RUN");
    }

    public Optional<String> findCallerOrgRole(Long orgId, SentinelUserPrincipal principal) {
        if (principal == null || principal.isApiKeyAuthenticated()) {
            return Optional.empty();
        }
        return organizationMemberRepository.findByOrganizationIdAndUserId(orgId, principal.getUserId())
                .map(OrganizationMemberEntity::getOrgRole);
    }

    private void enforceOrgAccess(
            OrganizationEntity org,
            SentinelUserPrincipal principal,
            Set<String> allowedOrgRoles,
            String requiredApiScope) {
        if (principal == null) {
            throw new AccessDeniedException("Authentication required");
        }
        if (principal.isApiKeyAuthenticated()) {
            if (!org.getId().equals(principal.getScopedOrganizationId())) {
                throw new AccessDeniedException("API key is scoped to a different organization");
            }
            if (requiredApiScope != null && !principal.hasApiKeyScope(requiredApiScope)) {
                throw new AccessDeniedException("API key lacks required scope: " + requiredApiScope);
            }
            return;
        }
        if (principal.getRole() == RoleType.ADMINISTRATOR) {
            return;
        }
        OrganizationMemberEntity member = organizationMemberRepository
                .findByOrganizationIdAndUserId(org.getId(), principal.getUserId())
                .orElseThrow(() -> new AccessDeniedException(
                        "Organization access denied: caller is not a member of " + org.getSlug()));
        if (!allowedOrgRoles.contains(member.getOrgRole())) {
            throw new AccessDeniedException("Organization role " + member.getOrgRole() + " cannot perform this operation");
        }
    }

    private void enforceProjectAccess(
            ProjectEntity project,
            SentinelUserPrincipal principal,
            boolean writeRequired,
            String requiredApiScope) {
        if (principal == null) {
            throw new AccessDeniedException("Authentication required");
        }
        if (principal.isApiKeyAuthenticated()) {
            if (project.getOrganization() == null
                    || !project.getOrganization().getId().equals(principal.getScopedOrganizationId())) {
                throw new AccessDeniedException("API key cannot access projects outside its organization");
            }
            if (principal.getScopedProjectId() != null
                    && !principal.getScopedProjectId().equals(project.getId())) {
                throw new AccessDeniedException("API key is restricted to a different project");
            }
            if (!principal.hasApiKeyScope(requiredApiScope)) {
                throw new AccessDeniedException("API key lacks required scope: " + requiredApiScope);
            }
            return;
        }

        if (project.getOrganization() != null) {
            if (writeRequired) {
                requireOrgWrite(project.getOrganization(), principal);
            } else {
                requireOrgRead(project.getOrganization(), principal);
            }
            return;
        }

        // Legacy compatibility for null-organization projects seeded outside multi-tenant SaaS flow
        boolean isOwner = project.getOwner() != null && project.getOwner().getId().equals(principal.getUserId());
        if (writeRequired) {
            if (!isOwner && !LEGACY_INTERNAL_WRITE_ROLES.contains(principal.getRole())) {
                throw new AccessDeniedException("Insufficient permissions for legacy project mutation");
            }
        } else if (!isOwner && principal.getRole() == RoleType.VIEWER) {
            throw new AccessDeniedException("Insufficient permissions to view legacy project");
        }
    }

    private String buildUniqueSlug(String rawBase) {
        String sanitized = rawBase.toLowerCase(Locale.ROOT)
                .replaceAll("[^a-z0-9-]+", "-")
                .replaceAll("^-+|-+$", "");
        if (sanitized.length() < 2) {
            sanitized = "ws-dev";
        }
        if (sanitized.length() > 48) {
            sanitized = sanitized.substring(0, 48);
        }
        if (organizationRepository.findBySlug(sanitized).isEmpty()) {
            return sanitized;
        }
        for (int suffix = 2; suffix < 100; suffix++) {
            String candidate = sanitized + "-" + suffix;
            if (organizationRepository.findBySlug(candidate).isEmpty()) {
                return candidate;
            }
        }
        return sanitized + "-" + UUID.randomUUID().toString().substring(0, 6);
    }
}

