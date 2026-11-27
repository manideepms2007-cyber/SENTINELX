package com.sentinelx.orchestration;

import com.sentinelx.authentication.AuditService;
import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.common.ResourceNotFoundException;
import com.sentinelx.common.ScopeViolationException;
import com.sentinelx.orchestration.dto.ScopeDtos.ScopeValidationResponse;
import com.sentinelx.persistence.entity.AssetEntity;
import com.sentinelx.persistence.entity.ProjectEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.repository.AssetRepository;
import com.sentinelx.persistence.repository.ProjectRepository;
import com.sentinelx.persistence.repository.UserRepository;
import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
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

    private final AssetRepository assetRepository;
    private final ProjectRepository projectRepository;
    private final UserRepository userRepository;
    private final AuditService auditService;
    private final boolean strictAllowlist;

    public TargetScopeService(
            AssetRepository assetRepository,
            ProjectRepository projectRepository,
            UserRepository userRepository,
            AuditService auditService,
            @Value("${sentinelx.security.strict-allowlist:true}") boolean strictAllowlist) {
        this.assetRepository = assetRepository;
        this.projectRepository = projectRepository;
        this.userRepository = userRepository;
        this.auditService = auditService;
        this.strictAllowlist = strictAllowlist;
    }

    public boolean isStrictAllowlist() {
        return strictAllowlist;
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
            if (!"ACTIVE".equals(project.getStatus())) {
                deny(targetUrl, projectKey, actor, actorUsername, ipAddress,
                        "Project is not ACTIVE: " + project.getStatus());
            }
            candidates = assetRepository.findByProjectIdAndAuthorizedTrue(project.getId());
        } else {
            candidates = assetRepository.findByAuthorizedTrue();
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

    private static int effectivePort(String scheme, int rawPort) {
        if (rawPort > 0) {
            return rawPort;
        }
        return "https".equalsIgnoreCase(scheme) ? 443 : 80;
    }

    private record ParsedTarget(String scheme, String host, int port) {
    }
}
