package com.sentinelx.orchestration;

import com.sentinelx.authentication.AuditService;
import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.authentication.TenantAccessService;
import com.sentinelx.common.ResourceNotFoundException;
import com.sentinelx.common.ScopeViolationException;
import com.sentinelx.orchestration.dto.ScopeDtos.ScopeValidationResponse;
import com.sentinelx.persistence.entity.AssetEntity;
import com.sentinelx.persistence.entity.ProjectEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.repository.AssetRepository;
import com.sentinelx.persistence.repository.ProjectRepository;
import com.sentinelx.persistence.repository.UserRepository;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Enforces fail-closed authorized-target-only scope verification backed by persisted asset approvals.
 */
@Service
public class TargetScopeService {

    private static final Set<String> BLOCKED_METADATA_HOSTS = Set.of(
            "169.254.169.254",
            "100.100.100.200",
            "0.0.0.0",
            "::",
            "[::]",
            "metadata.google.internal",
            "metadata.azure.internal");

    private static final Set<String> LOOPBACK_HOSTS = Set.of(
            "localhost",
            "127.0.0.1",
            "::1",
            "[::1]");

    private static final Pattern OBFUSCATED_NUMERIC_HOST =
            Pattern.compile("^(?:0x[0-9a-f]+|\\d+)$", Pattern.CASE_INSENSITIVE);

    private final AssetRepository assetRepository;
    private final ProjectRepository projectRepository;
    private final UserRepository userRepository;
    private final AuditService auditService;
    private final TenantAccessService tenantAccessService;
    private final boolean strictAllowlist;

    public TargetScopeService(
            AssetRepository assetRepository,
            ProjectRepository projectRepository,
            UserRepository userRepository,
            AuditService auditService,
            boolean strictAllowlist) {
        this(assetRepository, projectRepository, userRepository, auditService, null, strictAllowlist);
    }

    @Autowired
    public TargetScopeService(
            AssetRepository assetRepository,
            ProjectRepository projectRepository,
            UserRepository userRepository,
            AuditService auditService,
            TenantAccessService tenantAccessService,
            @Value("${sentinelx.security.strict-allowlist:true}") boolean strictAllowlist) {
        this.assetRepository = assetRepository;
        this.projectRepository = projectRepository;
        this.userRepository = userRepository;
        this.auditService = auditService;
        this.tenantAccessService = tenantAccessService;
        this.strictAllowlist = strictAllowlist;
    }

    public boolean isStrictAllowlist() {
        return strictAllowlist;
    }

    /**
     * Validates candidate target strings during asset onboarding to block metadata IPs and embedded credentials.
     */
    public void validateCandidateTarget(String targetValue, String assetType) {
        String trimmed = targetValue == null ? "" : targetValue.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("Target baseUrlOrHost must not be blank");
        }
        if (trimmed.contains("://")) {
            URI uri = parseUriOrThrow(trimmed);
            String scheme = uri.getScheme();
            if (scheme == null || (!scheme.equalsIgnoreCase("http") && !scheme.equalsIgnoreCase("https"))) {
                throw new IllegalArgumentException("Unsupported target URL scheme: " + scheme);
            }
            if (uri.getRawUserInfo() != null) {
                throw new ScopeViolationException("Target URL must not contain embedded credentials");
            }
            assertHostSafe(uri.getHost());
            return;
        }
        if ("WEB_APP".equalsIgnoreCase(assetType) || "REST_API".equalsIgnoreCase(assetType)) {
            assertHostSafe(trimmed);
        } else if (trimmed.contains("@")) {
            throw new ScopeViolationException("Target host must not contain embedded credentials");
        } else {
            String hostOnly = trimmed.toLowerCase(Locale.ROOT);
            if (BLOCKED_METADATA_HOSTS.contains(hostOnly) || hostOnly.startsWith("169.254.")) {
                throw new ScopeViolationException("Blocked cloud metadata or unspecified target host: " + hostOnly);
            }
        }
    }

    /**
     * Returns true only when the asset target resolves strictly to local loopback addresses.
     */
    public boolean isLoopbackTarget(String baseUrlOrHost) {
        if (baseUrlOrHost == null || baseUrlOrHost.isBlank()) {
            return false;
        }
        String trimmed = baseUrlOrHost.trim();
        String host = trimmed;
        if (trimmed.contains("://")) {
            URI uri = URI.create(trimmed);
            host = uri.getHost();
        } else if (trimmed.contains(":") && !trimmed.startsWith("[")) {
            host = trimmed.substring(0, trimmed.indexOf(':'));
        }
        if (host == null) {
            return false;
        }
        return LOOPBACK_HOSTS.contains(host.trim().toLowerCase(Locale.ROOT));
    }

    @Transactional(noRollbackFor = ScopeViolationException.class)
    public ScopeValidationResponse assertAuthorized(
            String targetUrl,
            String projectKey,
            SentinelUserPrincipal principal,
            String ipAddress) {
        UserEntity actor = principal != null
                ? userRepository.findByUsername(principal.getUsername()).orElse(null)
                : null;
        String actorUsername = principal != null ? principal.getUsername() : "system";

        ParsedTarget parsed = parseAndSanitize(targetUrl, projectKey, actor, actorUsername, ipAddress);

        List<AssetEntity> candidates;
        if (projectKey != null && !projectKey.isBlank()) {
            String normalizedKey = projectKey.trim().toUpperCase(Locale.ROOT);
            ProjectEntity project = projectRepository.findByProjectKey(normalizedKey)
                    .orElseThrow(() -> new ResourceNotFoundException("Project not found: " + normalizedKey));
            if (tenantAccessService != null && principal != null) {
                tenantAccessService.requireProjectRead(project, principal);
            }
            if (!"ACTIVE".equals(project.getStatus())) {
                deny(targetUrl, projectKey, actor, actorUsername, ipAddress,
                        "Project is not ACTIVE: " + project.getStatus());
            }
            candidates = assetRepository.findByProjectIdAndAuthorizedTrue(project.getId());
        } else {
            candidates = filterGlobalCandidatesForPrincipal(assetRepository.findByAuthorizedTrue(), principal);
        }

        AssetEntity matched = candidates.stream()
                .filter(asset -> asset.isAuthorized()
                        && asset.getAuthorizationRef() != null
                        && !asset.getAuthorizationRef().isBlank()
                        && "ACTIVE".equals(asset.getProject().getStatus())
                        && matchesTarget(parsed, asset.getBaseUrlOrHost()))
                .findFirst()
                .orElse(null);

        if (matched == null) {
            String reason = "Target '" + targetUrl + "' is not an explicitly authorized asset";
            deny(targetUrl, projectKey, actor, actorUsername, ipAddress, reason);
        }

        auditService.record(
                actor,
                actorUsername,
                "SCOPE_VALIDATION",
                "ASSET",
                String.valueOf(matched.getId()),
                "SUCCESS",
                ipAddress,
                Map.of(
                        "targetUrl", targetUrl,
                        "host", parsed.host(),
                        "projectKey", matched.getProject().getProjectKey(),
                        "authorizationRef", matched.getAuthorizationRef()));

        return new ScopeValidationResponse(
                targetUrl,
                matched.getProject().getProjectKey(),
                true,
                parsed.host(),
                matched.getId(),
                matched.getAuthorizationRef(),
                "Authorized target matched asset ID " + matched.getId());
    }

    private ParsedTarget parseAndSanitize(
            String targetUrl,
            String projectKey,
            UserEntity actor,
            String actorUsername,
            String ipAddress) {
        URI uri;
        try {
            uri = URI.create(targetUrl.trim());
        } catch (IllegalArgumentException ex) {
            deny(targetUrl, projectKey, actor, actorUsername, ipAddress, "Malformed target URI");
            throw new IllegalStateException("Unreachable");
        }

        String scheme = uri.getScheme();
        if (scheme == null || (!scheme.equalsIgnoreCase("http") && !scheme.equalsIgnoreCase("https"))) {
            deny(targetUrl, projectKey, actor, actorUsername, ipAddress,
                    "Unsupported target scheme: " + scheme);
        }
        if (uri.getRawUserInfo() != null) {
            deny(targetUrl, projectKey, actor, actorUsername, ipAddress,
                    "Target URL must not contain embedded credentials");
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            deny(targetUrl, projectKey, actor, actorUsername, ipAddress, "Missing target hostname");
        }
        String normalizedHost = host.trim().toLowerCase(Locale.ROOT);
        if (BLOCKED_METADATA_HOSTS.contains(normalizedHost) || normalizedHost.startsWith("169.254.")) {
            deny(targetUrl, projectKey, actor, actorUsername, ipAddress,
                    "Blocked cloud metadata or unspecified target host: " + normalizedHost);
        }
        return new ParsedTarget(scheme.toLowerCase(Locale.ROOT), normalizedHost, effectivePort(scheme, uri.getPort()));
    }

    private void deny(
            String targetUrl,
            String projectKey,
            UserEntity actor,
            String actorUsername,
            String ipAddress,
            String reason) {
        auditService.recordGuaranteed(
                actor,
                actorUsername,
                "SCOPE_VALIDATION",
                projectKey != null && !projectKey.isBlank() ? "PROJECT" : "TARGET",
                projectKey != null ? projectKey.trim().toUpperCase(Locale.ROOT) : null,
                "DENIED",
                ipAddress,
                Map.of("targetUrl", targetUrl, "reason", reason));
        throw new ScopeViolationException(reason);
    }

    private static boolean matchesTarget(ParsedTarget target, String registeredBase) {
        String candidate = registeredBase == null ? "" : registeredBase.trim();
        if (candidate.isEmpty()) {
            return false;
        }
        if (candidate.contains("://")) {
            URI regUri;
            try {
                regUri = URI.create(candidate);
            } catch (IllegalArgumentException ex) {
                return false;
            }
            String regScheme = regUri.getScheme();
            String regHost = regUri.getHost();
            if (regScheme == null || regHost == null) {
                return false;
            }
            if (!target.scheme().equalsIgnoreCase(regScheme)) {
                return false;
            }
            if (!target.host().equals(regHost.trim().toLowerCase(Locale.ROOT))) {
                return false;
            }
            return effectivePort(regScheme, regUri.getPort()) == target.port();
        }
        return target.host().equals(candidate.toLowerCase(Locale.ROOT));
    }

    private List<AssetEntity> filterGlobalCandidatesForPrincipal(
            List<AssetEntity> rawCandidates,
            SentinelUserPrincipal principal) {
        if (tenantAccessService == null || principal == null || tenantAccessService.isGlobalAdminSession(principal)) {
            return rawCandidates;
        }
        Set<Long> allowedOrgIds = Set.copyOf(tenantAccessService.resolveReadableOrganizationIds(principal));
        return rawCandidates.stream()
                .filter(asset -> {
                    ProjectEntity project = asset.getProject();
                    if (principal.isApiKeyAuthenticated() && principal.getScopedProjectId() != null
                            && !principal.getScopedProjectId().equals(project.getId())) {
                        return false;
                    }
                    if (project.getOrganization() != null) {
                        return allowedOrgIds.contains(project.getOrganization().getId());
                    }
                    return project.getOwner() != null && project.getOwner().getId().equals(principal.getUserId());
                })
                .toList();
    }

    private static URI parseUriOrThrow(String target) {
        try {
            return URI.create(target);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Malformed target URI: " + ex.getMessage());
        }
    }

    private static void assertHostSafe(String rawHost) {
        if (rawHost == null || rawHost.isBlank()) {
            throw new IllegalArgumentException("Missing target hostname");
        }
        String normalizedHost = rawHost.trim().toLowerCase(Locale.ROOT);
        String bareHost = normalizedHost.startsWith("[") && normalizedHost.endsWith("]")
                ? normalizedHost.substring(1, normalizedHost.length() - 1)
                : normalizedHost;
        if (BLOCKED_METADATA_HOSTS.contains(bareHost) || bareHost.startsWith("169.254.")) {
            throw new ScopeViolationException("Blocked cloud metadata or unspecified target host: " + bareHost);
        }
        if (OBFUSCATED_NUMERIC_HOST.matcher(bareHost).matches()) {
            throw new ScopeViolationException("Blocked obfuscated numeric target host: " + bareHost);
        }
        if (bareHost.contains(":") || bareHost.matches("^\\d{1,3}(?:\\.\\d{1,3}){3}$")) {
            try {
                if (isUnsafeResolvedIp(InetAddress.getByName(bareHost), true)) {
                    throw new ScopeViolationException(
                            "Blocked non-routable, metadata, CGNAT, or ULA IP address: " + bareHost);
                }
            } catch (UnknownHostException ex) {
                throw new ScopeViolationException("Malformed target IP literal: " + bareHost);
            }
            return;
        }
        if (!LOOPBACK_HOSTS.contains(normalizedHost) && !bareHost.endsWith(".local")) {
            try {
                for (InetAddress resolved : InetAddress.getAllByName(bareHost)) {
                    if (isUnsafeResolvedIp(resolved, false)) {
                        throw new ScopeViolationException(
                                "Blocked DNS resolution to internal/metadata IP for host: " + bareHost);
                    }
                }
            } catch (UnknownHostException ignored) {
                // Offline/synthetic test hostnames fall through to database allowlist matching.
            }
        }
    }

    private static boolean isUnsafeResolvedIp(InetAddress addr, boolean allowLoopback) {
        if (addr.isAnyLocalAddress() || addr.isLinkLocalAddress() || addr.isMulticastAddress()) {
            return true;
        }
        if (!allowLoopback && (addr.isLoopbackAddress() || addr.isSiteLocalAddress())) {
            return true;
        }
        byte[] raw = addr.getAddress();
        if (raw.length == 4) {
            int b0 = raw[0] & 0xFF;
            int b1 = raw[1] & 0xFF;
            if (b0 == 100 && b1 >= 64 && b1 <= 127) {
                return true;
            }
            if (b0 == 169 && b1 == 254) {
                return true;
            }
        }
        if (addr instanceof Inet6Address) {
            return (raw[0] & 0xFE) == 0xFC;
        }
        return false;
    }

    private static int effectivePort(String scheme, int rawPort) {
        if (rawPort > 0) {
            return rawPort;
        }
        return "https".equalsIgnoreCase(scheme) ? 443 : 80;
    }

    private record ParsedTarget(String scheme, String host, int port) {
    }
}
