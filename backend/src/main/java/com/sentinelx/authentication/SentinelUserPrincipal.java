package com.sentinelx.authentication;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Set;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

/**
 * Authenticated SentinelX operator or scoped CI/CD API key principal populated from verified credentials.
 */
public class SentinelUserPrincipal implements UserDetails {

    private final Long userId;
    private final String username;
    private final RoleType role;
    private final boolean enabled;
    private final boolean accountNonLocked;
    private final Long apiKeyId;
    private final Long scopedOrganizationId;
    private final Long scopedProjectId;
    private final Set<String> apiKeyScopes;

    public SentinelUserPrincipal(
            Long userId,
            String username,
            RoleType role,
            boolean enabled,
            boolean accountNonLocked) {
        this(userId, username, role, enabled, accountNonLocked, null, null, null, Set.of());
    }

    public SentinelUserPrincipal(
            Long userId,
            String username,
            RoleType role,
            boolean enabled,
            boolean accountNonLocked,
            Long apiKeyId,
            Long scopedOrganizationId,
            Long scopedProjectId,
            Set<String> apiKeyScopes) {
        this.userId = userId;
        this.username = username;
        this.role = role;
        this.enabled = enabled;
        this.accountNonLocked = accountNonLocked;
        this.apiKeyId = apiKeyId;
        this.scopedOrganizationId = scopedOrganizationId;
        this.scopedProjectId = scopedProjectId;
        this.apiKeyScopes = apiKeyScopes != null ? Set.copyOf(apiKeyScopes) : Set.of();
    }

    public Long getUserId() {
        return userId;
    }

    public RoleType getRole() {
        return role;
    }

    public Long getApiKeyId() {
        return apiKeyId;
    }

    public Long getScopedOrganizationId() {
        return scopedOrganizationId;
    }

    public Long getScopedProjectId() {
        return scopedProjectId;
    }

    public Set<String> getApiKeyScopes() {
        return apiKeyScopes;
    }

    public boolean isApiKeyAuthenticated() {
        return apiKeyId != null;
    }

    public boolean hasApiKeyScope(String requiredScope) {
        if (!isApiKeyAuthenticated()) {
            return true;
        }
        return apiKeyScopes.contains(requiredScope);
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        Set<GrantedAuthority> authorities = new LinkedHashSet<>();
        if (isApiKeyAuthenticated()) {
            authorities.add(new SimpleGrantedAuthority("ROLE_API_KEY"));
            for (String scope : apiKeyScopes) {
                authorities.add(new SimpleGrantedAuthority("SCOPE_" + scope));
            }
        } else {
            authorities.add(new SimpleGrantedAuthority("ROLE_" + role.name()));
        }
        return authorities;
    }

    @Override
    public String getPassword() {
        return "";
    }

    @Override
    public String getUsername() {
        return username;
    }

    @Override
    public boolean isAccountNonExpired() {
        return true;
    }

    @Override
    public boolean isAccountNonLocked() {
        return accountNonLocked;
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return true;
    }

    @Override
    public boolean isEnabled() {
        return enabled;
    }
}
