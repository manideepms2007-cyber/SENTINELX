package com.sentinelx.orchestration;

import com.sentinelx.common.ScopeViolationException;
import com.sentinelx.persistence.entity.AssetEntity;
import com.sentinelx.persistence.entity.RunnerAgentEntity;
import com.sentinelx.persistence.repository.RunnerAgentRepository;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Hashtable;
import java.util.Locale;
import java.util.Set;
import javax.naming.Context;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.InitialDirContext;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Verifies real external ownership proofs (HTTP well-known, DNS TXT, GitHub repo file, agent registration).
 */
@Component
public class OwnershipProofVerifier {

    private static final int CONNECT_TIMEOUT_MS = 5000;
    private static final int READ_TIMEOUT_MS = 5000;
    private static final int MAX_BODY_BYTES = 8192;
    private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "::1");

    private final RunnerAgentRepository runnerAgentRepository;

    public OwnershipProofVerifier() {
        this(null);
    }

    @Autowired
    public OwnershipProofVerifier(RunnerAgentRepository runnerAgentRepository) {
        this.runnerAgentRepository = runnerAgentRepository;
    }

    public void verifyExternalProof(AssetEntity asset, String method, String expectedToken) {
        String normalized = method == null ? "" : method.trim().toUpperCase(Locale.ROOT);
        switch (normalized) {
            case "LOCAL_LAB" -> {
                if (!isLoopbackTarget(asset.getBaseUrlOrHost())) {
                    throw new ScopeViolationException(
                            "LOCAL_LAB verification is restricted to localhost / 127.0.0.1 targets");
                }
            }
            case "HTTP_WELL_KNOWN" -> verifyHttpWellKnown(asset.getBaseUrlOrHost(), expectedToken);
            case "DNS_TXT" -> verifyDnsTxt(asset.getBaseUrlOrHost(), expectedToken);
            case "GITHUB_APP" -> verifyGithubRepository(asset.getRepositoryUrl(), expectedToken);
            case "AGENT_TOKEN" -> {
                if (asset.getAgentId() == null || asset.getAgentId().isBlank()) {
                    throw new ScopeViolationException(
                            "AGENT_TOKEN verification requires a bound self-hosted agentId on the asset");
                }
                if (runnerAgentRepository != null) {
                    String key = asset.getAgentId().trim().toLowerCase(Locale.ROOT);
                    RunnerAgentEntity agent = runnerAgentRepository.findByAgentKey(key)
                            .orElseThrow(() -> new ScopeViolationException(
                                    "AGENT_TOKEN verification failed: runner agent not registered: " + key));
                    if (agent.isRevoked() || agent.isTokenExpired()) {
                        throw new ScopeViolationException(
                                "AGENT_TOKEN verification failed: runner agent credential is revoked or expired: "
                                        + key);
                    }
                    if ("OFFLINE".equalsIgnoreCase(agent.getStatus())
                            || agent.getLastHeartbeatAt() == null
                            || agent.getLastHeartbeatAt().isBefore(Instant.now().minusSeconds(600))) {
                        throw new ScopeViolationException(
                                "AGENT_TOKEN verification failed: runner agent has no active heartbeat: " + key);
                    }
                    if (asset.getProject() != null
                            && asset.getProject().getOrganization() != null
                            && agent.getOrganization() != null
                            && !asset.getProject().getOrganization().getId().equals(agent.getOrganization().getId())) {
                        throw new ScopeViolationException(
                                "AGENT_TOKEN verification failed: runner agent belongs to a different organization");
                    }
                }
            }
            default -> throw new ScopeViolationException("Unsupported verification method: " + normalized);
        }
    }

    private void verifyHttpWellKnown(String baseUrlOrHost, String expectedToken) {
        URI base = normalizeHttpUri(baseUrlOrHost);
        String origin = base.getScheme().toLowerCase(Locale.ROOT) + "://" + base.getHost()
                + (base.getPort() > 0 ? ":" + base.getPort() : "");
        String proofUrl = origin + "/.well-known/sentinelx-verification.txt";
        String body = fetchProofDocument(proofUrl, isLoopbackTarget(baseUrlOrHost));
        if (!body.contains(expectedToken)) {
            throw new ScopeViolationException(
                    "Ownership verification failed: verification token not found at " + proofUrl);
        }
    }

    private void verifyDnsTxt(String baseUrlOrHost, String expectedToken) {
        String host = extractHostname(baseUrlOrHost);
        if (host == null || LOOPBACK_HOSTS.contains(host) || looksLikeIpLiteral(host)) {
            throw new ScopeViolationException(
                    "DNS_TXT verification requires a public domain hostname on the asset");
        }
        String lookupName = "_sentinelx-challenge." + host;
        if (!lookupDnsTxtContains(lookupName, expectedToken)) {
            throw new ScopeViolationException(
                    "Ownership verification failed: DNS TXT record " + lookupName
                            + " does not contain the verification token");
        }
    }

    private void verifyGithubRepository(String repositoryUrl, String expectedToken) {
        if (repositoryUrl == null || repositoryUrl.isBlank()) {
            throw new ScopeViolationException("GITHUB_APP verification requires repositoryUrl on the asset");
        }
        URI repoUri;
        try {
            repoUri = URI.create(repositoryUrl.trim());
        } catch (IllegalArgumentException ex) {
            throw new ScopeViolationException("Malformed repositoryUrl for GITHUB_APP verification");
        }
        String scheme = repoUri.getScheme();
        String host = repoUri.getHost() == null ? "" : repoUri.getHost().trim().toLowerCase(Locale.ROOT);
        if (scheme == null || (!"https".equalsIgnoreCase(scheme) && !"http".equalsIgnoreCase(scheme)) || host.isBlank()) {
            throw new ScopeViolationException("Invalid repositoryUrl scheme/host for GITHUB_APP verification");
        }

        String proofUrl;
        if ("github.com".equals(host) || "www.github.com".equals(host)) {
            String path = repoUri.getPath() == null ? "" : repoUri.getPath().replaceAll("^/+|/+$", "");
            if (path.endsWith(".git")) {
                path = path.substring(0, path.length() - 4);
            }
            String[] segments = path.split("/");
            if (segments.length < 2 || segments[0].isBlank() || segments[1].isBlank()) {
                throw new ScopeViolationException(
                        "GITHUB_APP repositoryUrl must point to github.com/<owner>/<repo>");
            }
            proofUrl = "https://raw.githubusercontent.com/" + segments[0] + "/" + segments[1]
                    + "/HEAD/.sentinelx-verify";
        } else if (LOOPBACK_HOSTS.contains(host)) {
            String cleanBase = repositoryUrl.trim();
            if (cleanBase.endsWith(".git")) {
                cleanBase = cleanBase.substring(0, cleanBase.length() - 4);
            }
            proofUrl = (cleanBase.endsWith("/") ? cleanBase : cleanBase + "/") + ".sentinelx-verify";
        } else {
            throw new ScopeViolationException(
                    "GITHUB_APP verification requires github.com or an authorized loopback git mirror");
        }

        String body = fetchProofDocument(proofUrl, isLoopbackTarget(repositoryUrl));
        if (!body.contains(expectedToken)) {
            throw new ScopeViolationException(
                    "Ownership verification failed: .sentinelx-verify proof missing expected token at " + proofUrl);
        }
    }

    protected String fetchProofDocument(String rawUrl, boolean allowLoopback) {
        URI uri = URI.create(rawUrl);
        assertSafeTargetHost(uri.getHost(), allowLoopback);
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) uri.toURL().openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
            conn.setReadTimeout(READ_TIMEOUT_MS);
            conn.setInstanceFollowRedirects(false);
            conn.setRequestProperty("Accept", "text/plain");
            conn.setRequestProperty("User-Agent", "SentinelX-Ownership-Verifier/1.0");
            int code = conn.getResponseCode();
            if (code < 200 || code >= 300) {
                throw new ScopeViolationException(
                        "Ownership verification HTTP proof failed with HTTP " + code + " at " + rawUrl);
            }
            try (InputStream in = conn.getInputStream()) {
                byte[] buf = in.readNBytes(MAX_BODY_BYTES);
                return new String(buf, StandardCharsets.UTF_8);
            }
        } catch (IOException ex) {
            throw new ScopeViolationException(
                    "Ownership verification HTTP proof unreachable at " + rawUrl + ": " + ex.getMessage());
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    protected boolean lookupDnsTxtContains(String dnsName, String expectedToken) {
        Hashtable<String, String> env = new Hashtable<>();
        env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.dns.DnsContextFactory");
        env.put("com.sun.jndi.dns.timeout.initial", "2000");
        env.put("com.sun.jndi.dns.timeout.retries", "1");
        try {
            InitialDirContext dirCtx = new InitialDirContext(env);
            Attributes attrs = dirCtx.getAttributes("dns:/" + dnsName, new String[] {"TXT"});
            Attribute txtAttr = attrs.get("TXT");
            if (txtAttr == null) {
                return false;
            }
            NamingEnumeration<?> all = txtAttr.getAll();
            while (all.hasMore()) {
                String value = String.valueOf(all.next()).replace("\"", "").trim();
                if (value.contains(expectedToken)) {
                    return true;
                }
            }
            return false;
        } catch (NamingException ex) {
            return false;
        }
    }

    private static void assertSafeTargetHost(String host, boolean allowLoopback) {
        if (host == null || host.isBlank()) {
            throw new ScopeViolationException("Missing hostname for ownership verification probe");
        }
        String lower = host.trim().toLowerCase(Locale.ROOT);
        if ("169.254.169.254".equals(lower)
                || "100.100.100.200".equals(lower)
                || "metadata.google.internal".equals(lower)
                || "metadata.azure.internal".equals(lower)
                || lower.startsWith("169.254.")) {
            throw new ScopeViolationException("Blocked metadata/internal target during ownership proof: " + lower);
        }
        try {
            InetAddress[] resolved = InetAddress.getAllByName(lower);
            for (InetAddress addr : resolved) {
                byte[] raw = addr.getAddress();
                boolean cgnat = raw.length == 4 && (raw[0] & 0xFF) == 100
                        && (raw[1] & 0xFF) >= 64 && (raw[1] & 0xFF) <= 127;
                boolean ipv6Ula = raw.length == 16 && (raw[0] & 0xFE) == 0xFC;
                if (addr.isLinkLocalAddress()
                        || addr.isAnyLocalAddress()
                        || addr.isMulticastAddress()
                        || cgnat
                        || ipv6Ula
                        || (addr.isSiteLocalAddress() && !addr.isLoopbackAddress())) {
                    throw new ScopeViolationException(
                            "Blocked non-public IP resolution during ownership proof: " + lower);
                }
                if (addr.isLoopbackAddress() && !allowLoopback) {
                    throw new ScopeViolationException(
                            "Loopback address disallowed for external verification method: " + lower);
                }
            }
        } catch (IOException ex) {
            throw new ScopeViolationException("Unable to resolve host for ownership verification: " + lower);
        }
    }

    private static URI normalizeHttpUri(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new ScopeViolationException("Asset target URL/host is missing");
        }
        String trimmed = raw.trim();
        String withScheme = trimmed.contains("://") ? trimmed : ("https://" + trimmed);
        try {
            URI uri = URI.create(withScheme);
            if (uri.getRawUserInfo() != null || uri.getHost() == null) {
                throw new ScopeViolationException("Malformed target URI for ownership verification");
            }
            return uri;
        } catch (IllegalArgumentException ex) {
            throw new ScopeViolationException("Malformed target URI for ownership verification");
        }
    }

    private static String extractHostname(String baseUrlOrHost) {
        try {
            return normalizeHttpUri(baseUrlOrHost).getHost().trim().toLowerCase(Locale.ROOT);
        } catch (ScopeViolationException ex) {
            return null;
        }
    }

    private static boolean isLoopbackTarget(String baseUrlOrHost) {
        String host = extractHostname(baseUrlOrHost);
        return host != null && LOOPBACK_HOSTS.contains(host);
    }

    private static boolean looksLikeIpLiteral(String host) {
        return host.matches("^[0-9.]+$") || host.contains(":");
    }
}
