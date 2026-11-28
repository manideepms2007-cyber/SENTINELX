package com.sentinelx.persistence.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;

/**
 * Target asset belonging to a project with explicit authorization metadata.
 */
@Entity
@Table(name = "assets")
public class AssetEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @NotNull
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private ProjectEntity project;

    @NotBlank
    @Size(max = 140)
    @Column(name = "name", nullable = false, length = 140)
    private String name;

    @NotBlank
    @Size(max = 32)
    @Column(name = "asset_type", nullable = false, length = 32)
    private String assetType;

    @NotBlank
    @Size(max = 255)
    @Column(name = "base_url_or_host", nullable = false, length = 255)
    private String baseUrlOrHost;

    @Column(name = "is_authorized", nullable = false)
    private boolean authorized;

    @Size(max = 160)
    @Column(name = "authorization_ref", length = 160)
    private String authorizationRef;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "authorized_by")
    private UserEntity authorizedBy;

    @Column(name = "authorized_at")
    private Instant authorizedAt;

    @NotBlank
    @Size(max = 16)
    @Column(name = "criticality", nullable = false, length = 16)
    private String criticality = "MEDIUM";

    @Size(max = 512)
    @Column(name = "repository_url", length = 512)
    private String repositoryUrl;

    @NotBlank
    @Size(max = 32)
    @Column(name = "verification_method", nullable = false, length = 32)
    private String verificationMethod = "ADMIN_APPROVAL";

    @Size(max = 128)
    @Column(name = "verification_token", length = 128)
    private String verificationToken;

    @Column(name = "verified_at")
    private Instant verifiedAt;

    @Size(max = 64)
    @Column(name = "agent_id", length = 64)
    private String agentId;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @AssertTrue(message = "Authorized assets must include a non-blank authorization reference")
    public boolean isAuthorizationReferenceConsistent() {
        return !authorized || (authorizationRef != null && !authorizationRef.isBlank());
    }

    public Long getId() {
        return id;
    }

    public ProjectEntity getProject() {
        return project;
    }

    public void setProject(ProjectEntity project) {
        this.project = project;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public String getAssetType() {
        return assetType;
    }

    public void setAssetType(String assetType) {
        this.assetType = assetType;
    }

    public String getBaseUrlOrHost() {
        return baseUrlOrHost;
    }

    public void setBaseUrlOrHost(String baseUrlOrHost) {
        this.baseUrlOrHost = baseUrlOrHost;
    }

    public boolean isAuthorized() {
        return authorized;
    }

    public void setAuthorized(boolean authorized) {
        this.authorized = authorized;
    }

    public String getAuthorizationRef() {
        return authorizationRef;
    }

    public void setAuthorizationRef(String authorizationRef) {
        this.authorizationRef = authorizationRef;
    }

    public UserEntity getAuthorizedBy() {
        return authorizedBy;
    }

    public void setAuthorizedBy(UserEntity authorizedBy) {
        this.authorizedBy = authorizedBy;
    }

    public Instant getAuthorizedAt() {
        return authorizedAt;
    }

    public void setAuthorizedAt(Instant authorizedAt) {
        this.authorizedAt = authorizedAt;
    }

    public String getCriticality() {
        return criticality;
    }

    public void setCriticality(String criticality) {
        this.criticality = criticality;
    }

    public String getRepositoryUrl() {
        return repositoryUrl;
    }

    public void setRepositoryUrl(String repositoryUrl) {
        this.repositoryUrl = repositoryUrl;
    }

    public String getVerificationMethod() {
        return verificationMethod;
    }

    public void setVerificationMethod(String verificationMethod) {
        this.verificationMethod = verificationMethod;
    }

    public String getVerificationToken() {
        return verificationToken;
    }

    public void setVerificationToken(String verificationToken) {
        this.verificationToken = verificationToken;
    }

    public Instant getVerifiedAt() {
        return verifiedAt;
    }

    public void setVerifiedAt(Instant verifiedAt) {
        this.verifiedAt = verifiedAt;
    }

    public String getAgentId() {
        return agentId;
    }

    public void setAgentId(String agentId) {
        this.agentId = agentId;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}

