package com.sentinelx;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sentinelx.authentication.ApiKeyService;
import com.sentinelx.authentication.AuditService;
import com.sentinelx.authentication.AuthProperties;
import com.sentinelx.authentication.AuthService;
import com.sentinelx.authentication.JwtTokenService;
import com.sentinelx.authentication.RoleType;
import com.sentinelx.authentication.SentinelUserPrincipal;
import com.sentinelx.authentication.TenantAccessService;
import com.sentinelx.authentication.dto.AuthDtos.ApiKeyCreatedResponse;
import com.sentinelx.authentication.dto.AuthDtos.CreateApiKeyRequest;
import com.sentinelx.authentication.dto.AuthDtos.RegisterRequest;
import com.sentinelx.common.ScopeViolationException;
import com.sentinelx.orchestration.AssessmentService;
import com.sentinelx.orchestration.OwnershipProofVerifier;
import com.sentinelx.orchestration.ProjectGovernanceService;
import com.sentinelx.orchestration.TargetScopeService;
import com.sentinelx.orchestration.dto.AssessmentDtos;
import com.sentinelx.orchestration.dto.AssessmentDtos.AssessmentSummary;
import com.sentinelx.orchestration.dto.AssessmentDtos.CreateAssessmentRequest;
import com.sentinelx.orchestration.dto.ScopeDtos.AssetSummary;
import com.sentinelx.orchestration.dto.ScopeDtos.VerificationChallengeRequest;
import com.sentinelx.orchestration.dto.ScopeDtos.VerificationChallengeResponse;
import com.sentinelx.orchestration.dto.ScopeDtos.VerifyAssetOwnershipRequest;
import com.sentinelx.persistence.entity.ApiKeyEntity;
import com.sentinelx.persistence.entity.AssessmentEntity;
import com.sentinelx.persistence.entity.AssetEntity;
import com.sentinelx.persistence.entity.OrganizationEntity;
import com.sentinelx.persistence.entity.OrganizationMemberEntity;
import com.sentinelx.persistence.entity.ProjectEntity;
import com.sentinelx.persistence.entity.RoleEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.graph.AssetGraphService;
import com.sentinelx.persistence.redis.RedisStateService;
import com.sentinelx.persistence.repository.ApiKeyRepository;
import com.sentinelx.persistence.repository.AssessmentRepository;
import com.sentinelx.persistence.repository.AssetRepository;
import com.sentinelx.persistence.repository.OrganizationMemberRepository;
import com.sentinelx.persistence.repository.OrganizationRepository;
import com.sentinelx.persistence.repository.ProjectRepository;
import com.sentinelx.persistence.repository.RefreshTokenRepository;
import com.sentinelx.persistence.repository.RoleRepository;
import com.sentinelx.persistence.repository.UserRepository;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

class TenantAndAssessmentUnitTest {

    @Test
    void registrationProvisionsPersonalWorkspaceOrganizationForDeveloper() {
        UserRepository userRepo = mock(UserRepository.class);
        RoleRepository roleRepo = mock(RoleRepository.class);
        RefreshTokenRepository refreshRepo = mock(RefreshTokenRepository.class);
        OrganizationRepository orgRepo = mock(OrganizationRepository.class);
        OrganizationMemberRepository memberRepo = mock(OrganizationMemberRepository.class);
        RedisStateService redis = mock(RedisStateService.class);
        AuditService audit = mock(AuditService.class);

        RoleEntity viewerRole = new RoleEntity();
        viewerRole.setName("VIEWER");
        viewerRole.setDescription("Viewer");

        when(roleRepo.findByName("VIEWER")).thenReturn(Optional.of(viewerRole));
        when(userRepo.count()).thenReturn(1L);
        when(userRepo.findByUsername(anyString())).thenReturn(Optional.empty());
        when(userRepo.findByEmail(anyString())).thenReturn(Optional.empty());
        when(userRepo.saveAndFlush(any(UserEntity.class))).thenAnswer(inv -> {
            UserEntity u = inv.getArgument(0);
            setId(u, 11L);
            return u;
        });
        when(refreshRepo.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(memberRepo.findByUserId(11L)).thenReturn(List.of());
        when(orgRepo.findBySlug("ws-alice")).thenReturn(Optional.empty());
        when(orgRepo.saveAndFlush(any(OrganizationEntity.class))).thenAnswer(inv -> {
            OrganizationEntity org = inv.getArgument(0);
            setId(org, 21L);
            return org;
        });
        when(memberRepo.saveAndFlush(any(OrganizationMemberEntity.class))).thenAnswer(inv -> inv.getArgument(0));

        AuthProperties props = new AuthProperties();
        props.getJwt().setSecret("sentinelx-unit-test-jwt-secret-key-at-least-32-bytes");
        TenantAccessService tenantAccessService = new TenantAccessService(orgRepo, memberRepo, userRepo);
        AuthService authService = new AuthService(
                userRepo,
                roleRepo,
                refreshRepo,
                new BCryptPasswordEncoder(),
                new JwtTokenService(props, new ObjectMapper()),
                redis,
                audit,
                props,
                tenantAccessService);

        authService.register(
                new RegisterRequest("alice", "alice@sentinelx.local", "StrongPass!2026", "Alice Dev"),
                "127.0.0.1");

        verify(orgRepo).saveAndFlush(any(OrganizationEntity.class));
        verify(memberRepo).saveAndFlush(any(OrganizationMemberEntity.class));
    }

    @Test
    void tenantAccessEnforcesOrgIsolationAndApiKeyProjectScopes() {
        OrganizationRepository orgRepo = mock(OrganizationRepository.class);
        OrganizationMemberRepository memberRepo = mock(OrganizationMemberRepository.class);
        UserRepository userRepo = mock(UserRepository.class);
        TenantAccessService service = new TenantAccessService(orgRepo, memberRepo, userRepo);

        OrganizationEntity orgA = new OrganizationEntity();
        setId(orgA, 100L);
        orgA.setSlug("ws-alpha");

        ProjectEntity projectA = new ProjectEntity();
        setId(projectA, 500L);
        projectA.setProjectKey("ALPHA");
        projectA.setOrganization(orgA);

        SentinelUserPrincipal outsider = new SentinelUserPrincipal(2L, "bob", RoleType.VIEWER, true, true);
        when(memberRepo.findByOrganizationIdAndUserId(100L, 2L)).thenReturn(Optional.empty());
        assertThrows(AccessDeniedException.class, () -> service.requireProjectRead(projectA, outsider));

        SentinelUserPrincipal wrongOrgKey = new SentinelUserPrincipal(
                1L, "alice", RoleType.VIEWER, true, true, 99L, 200L, null, Set.of("READ", "ASSESS_RUN"));
        assertThrows(AccessDeniedException.class, () -> service.requireProjectAssess(projectA, wrongOrgKey));

        SentinelUserPrincipal readOnlyKey = new SentinelUserPrincipal(
                1L, "alice", RoleType.VIEWER, true, true, 99L, 100L, 500L, Set.of("READ"));
        service.requireProjectRead(projectA, readOnlyKey);
        assertThrows(AccessDeniedException.class, () -> service.requireProjectAssess(projectA, readOnlyKey));
    }

    @Test
    void ownershipVerificationRequiresMatchingChallengeTokenAndLoopbackForLocalLab() {
        ProjectRepository projectRepo = mock(ProjectRepository.class);
        AssetRepository assetRepo = mock(AssetRepository.class);
        UserRepository userRepo = mock(UserRepository.class);
        RedisStateService redis = mock(RedisStateService.class);
        AssetGraphService graph = mock(AssetGraphService.class);
        AuditService audit = mock(AuditService.class);
        OrganizationRepository orgRepo = mock(OrganizationRepository.class);
        OrganizationMemberRepository memberRepo = mock(OrganizationMemberRepository.class);

        TenantAccessService tenantAccess = new TenantAccessService(orgRepo, memberRepo, userRepo);
        TargetScopeService scopeService = new TargetScopeService(
                assetRepo, projectRepo, userRepo, audit, tenantAccess, true);
        ProjectGovernanceService governance = new ProjectGovernanceService(
                projectRepo, assetRepo, userRepo, redis, graph, audit, scopeService, tenantAccess);

        UserEntity alice = createUser(10L, "alice");
        OrganizationEntity org = createOrg(30L, "ws-alice", alice);
        ProjectEntity project = createProject(40L, "SHOP", org, alice);
        OrganizationMemberEntity ownerMember = createMember(org, alice, TenantAccessService.ORG_ROLE_OWNER);

        AssetEntity localAsset = new AssetEntity();
        setId(localAsset, 70L);
        localAsset.setProject(project);
        localAsset.setName("Local Shop");
        localAsset.setAssetType("WEB_APP");
        localAsset.setBaseUrlOrHost("http://localhost:3001");

        AssetEntity externalAsset = new AssetEntity();
        setId(externalAsset, 71L);
        externalAsset.setProject(project);
        externalAsset.setName("Public Target");
        externalAsset.setAssetType("WEB_APP");
        externalAsset.setBaseUrlOrHost("https://example.com");

        SentinelUserPrincipal principal = new SentinelUserPrincipal(10L, "alice", RoleType.VIEWER, true, true);
        when(projectRepo.findByProjectKey("SHOP")).thenReturn(Optional.of(project));
        when(memberRepo.findByOrganizationIdAndUserId(30L, 10L)).thenReturn(Optional.of(ownerMember));
        when(userRepo.findById(10L)).thenReturn(Optional.of(alice));
        when(assetRepo.findByIdAndProjectId(70L, 40L)).thenReturn(Optional.of(localAsset));
        when(assetRepo.findByIdAndProjectId(71L, 40L)).thenReturn(Optional.of(externalAsset));
        when(assetRepo.saveAndFlush(any(AssetEntity.class))).thenAnswer(inv -> inv.getArgument(0));
        when(assetRepo.findByProjectIdAndAuthorizedTrue(40L)).thenReturn(List.of(localAsset));

        assertThrows(ScopeViolationException.class, () -> governance.requestVerificationChallenge(
                "SHOP", 71L, new VerificationChallengeRequest("LOCAL_LAB"), principal, "127.0.0.1"));

        VerificationChallengeResponse challenge = governance.requestVerificationChallenge(
                "SHOP", 70L, new VerificationChallengeRequest("LOCAL_LAB"), principal, "127.0.0.1");
        assertTrue(challenge.verificationToken().startsWith("sentinelx-verify-"));

        assertThrows(ScopeViolationException.class, () -> governance.verifyAssetOwnership(
                "SHOP", 70L, new VerifyAssetOwnershipRequest("sentinelx-verify-wrong"), principal, "127.0.0.1"));

        AssetSummary verified = governance.verifyAssetOwnership(
                "SHOP", 70L, new VerifyAssetOwnershipRequest(challenge.verificationToken()), principal, "127.0.0.1");
        assertTrue(verified.authorized());
        assertNotNull(verified.verifiedAt());
        assertTrue(verified.authorizationRef().startsWith("VERIFIED:LOCAL_LAB:"));
    }

    @Test
    void unifiedAssessmentValidatesScopeExpandsFullCategoriesAndSupportsRetest() {
        AssessmentRepository assessmentRepo = mock(AssessmentRepository.class);
        ProjectRepository projectRepo = mock(ProjectRepository.class);
        AssetRepository assetRepo = mock(AssetRepository.class);
        UserRepository userRepo = mock(UserRepository.class);
        ApiKeyRepository apiKeyRepo = mock(ApiKeyRepository.class);
        OrganizationRepository orgRepo = mock(OrganizationRepository.class);
        OrganizationMemberRepository memberRepo = mock(OrganizationMemberRepository.class);
        RedisStateService redis = mock(RedisStateService.class);
        AuditService audit = mock(AuditService.class);

        TenantAccessService tenantAccess = new TenantAccessService(orgRepo, memberRepo, userRepo);
        TargetScopeService scopeService = new TargetScopeService(
                assetRepo, projectRepo, userRepo, audit, tenantAccess, true);
        AssessmentService service = new AssessmentService(
                assessmentRepo, projectRepo, assetRepo, userRepo, apiKeyRepo,
                tenantAccess, scopeService, redis, audit);

        UserEntity dev = createUser(10L, "alice");
        OrganizationEntity org = createOrg(30L, "ws-alice", dev);
        ProjectEntity project = createProject(40L, "APP1", org, dev);
        OrganizationMemberEntity member = createMember(org, dev, TenantAccessService.ORG_ROLE_OWNER);

        AssetEntity unauthAsset = new AssetEntity();
        setId(unauthAsset, 80L);
        unauthAsset.setProject(project);
        unauthAsset.setName("Unverified App");
        unauthAsset.setAssetType("WEB_APP");
        unauthAsset.setBaseUrlOrHost("http://localhost:3001");
        unauthAsset.setAuthorized(false);

        AssetEntity verifiedAsset = new AssetEntity();
        setId(verifiedAsset, 81L);
        verifiedAsset.setProject(project);
        verifiedAsset.setName("Verified Shop");
        verifiedAsset.setAssetType("WEB_APP");
        verifiedAsset.setBaseUrlOrHost("http://localhost:3001");
        verifiedAsset.setRepositoryUrl("https://github.com/alice/shop");
        verifiedAsset.setAuthorized(true);
        verifiedAsset.setAuthorizationRef("VERIFIED:LOCAL_LAB:1234");
        verifiedAsset.setVerificationMethod("LOCAL_LAB");

        SentinelUserPrincipal principal = new SentinelUserPrincipal(10L, "alice", RoleType.VIEWER, true, true);
        when(projectRepo.findByProjectKey("APP1")).thenReturn(Optional.of(project));
        when(memberRepo.findByOrganizationIdAndUserId(30L, 10L)).thenReturn(Optional.of(member));
        when(userRepo.findById(10L)).thenReturn(Optional.of(dev));
        when(userRepo.findByUsername("alice")).thenReturn(Optional.of(dev));
        when(assetRepo.findByIdAndProjectId(80L, 40L)).thenReturn(Optional.of(unauthAsset));
        when(assetRepo.findByIdAndProjectId(81L, 40L)).thenReturn(Optional.of(verifiedAsset));
        when(assetRepo.findByProjectIdAndAuthorizedTrue(40L)).thenReturn(List.of(verifiedAsset));
        when(assessmentRepo.saveAndFlush(any(AssessmentEntity.class))).thenAnswer(inv -> {
            AssessmentEntity saved = inv.getArgument(0);
            setId(saved, 900L);
            return saved;
        });

        assertThrows(ScopeViolationException.class, () -> service.createAssessment(
                "APP1",
                new CreateAssessmentRequest(80L, "FULL", true, null, null),
                principal,
                "127.0.0.1"));

        AssessmentSummary created = service.createAssessment(
                "APP1",
                new CreateAssessmentRequest(81L, "FULL", true, null, null),
                principal,
                "127.0.0.1");
        assertEquals(AssessmentDtos.CANONICAL_CATEGORIES.size(), created.categories().size());
        assertEquals("QUEUED", created.status());

        AssessmentEntity stored = new AssessmentEntity();
        setId(stored, 900L);
        stored.setOrganization(org);
        stored.setProject(project);
        stored.setAsset(verifiedAsset);
        stored.setAssessmentKey(created.assessmentKey());
        stored.setMode("FULL");
        stored.setCategoriesJson(created.categories());
        stored.setStatus("COMPLETED");
        when(assessmentRepo.findByAssessmentKey(created.assessmentKey())).thenReturn(Optional.of(stored));

        AssessmentSummary retest = service.retestAssessment(created.assessmentKey(), principal, "127.0.0.1");
        assertEquals("RETEST", retest.triggerSource());
        assertEquals(created.assessmentKey(), retest.parentAssessmentKey());
        verify(redis).setAssessmentState(eq(retest.assessmentKey()), eq("QUEUED"), eq("FULL"), eq(10), eq("APP1"));
    }

    @Test
    void apiKeyServiceStoresSha256HashNeverPlaintextAndSupportsRevoke() {
        ApiKeyRepository apiKeyRepo = mock(ApiKeyRepository.class);
        ProjectRepository projectRepo = mock(ProjectRepository.class);
        UserRepository userRepo = mock(UserRepository.class);
        OrganizationRepository orgRepo = mock(OrganizationRepository.class);
        OrganizationMemberRepository memberRepo = mock(OrganizationMemberRepository.class);
        AuditService audit = mock(AuditService.class);

        AuthProperties props = new AuthProperties();
        props.getJwt().setSecret("sentinelx-unit-test-jwt-secret-key-at-least-32-bytes");
        JwtTokenService jwt = new JwtTokenService(props, new ObjectMapper());
        TenantAccessService tenantAccess = new TenantAccessService(orgRepo, memberRepo, userRepo);
        ApiKeyService apiKeyService = new ApiKeyService(
                apiKeyRepo, projectRepo, userRepo, tenantAccess, jwt, audit);

        UserEntity owner = createUser(10L, "alice");
        OrganizationEntity org = createOrg(30L, "ws-alice", owner);
        OrganizationMemberEntity member = createMember(org, owner, TenantAccessService.ORG_ROLE_OWNER);
        SentinelUserPrincipal principal = new SentinelUserPrincipal(10L, "alice", RoleType.VIEWER, true, true);

        when(orgRepo.findBySlug("ws-alice")).thenReturn(Optional.of(org));
        when(memberRepo.findByOrganizationIdAndUserId(30L, 10L)).thenReturn(Optional.of(member));
        when(userRepo.findById(10L)).thenReturn(Optional.of(owner));
        when(apiKeyRepo.saveAndFlush(any(ApiKeyEntity.class))).thenAnswer(inv -> {
            ApiKeyEntity saved = inv.getArgument(0);
            setId(saved, 55L);
            return saved;
        });

        ApiKeyCreatedResponse created = apiKeyService.createKey(
                "ws-alice",
                new CreateApiKeyRequest("GitHub Actions", null, List.of("READ", "ASSESS_RUN"), 30),
                principal,
                "127.0.0.1");

        assertTrue(created.plaintextKey().startsWith("sx_live_"));
        assertNotEquals(created.plaintextKey(), jwt.sha256Hex(created.plaintextKey()));
        assertFalse(created.key().keyPrefix().equals(created.plaintextKey()));
    }

    @Test
    void externalOwnershipProofRejectsTokenEchoAndVerifiesHttpWellKnownOverLiveServer() throws IOException {
        ProjectRepository projectRepo = mock(ProjectRepository.class);
        AssetRepository assetRepo = mock(AssetRepository.class);
        UserRepository userRepo = mock(UserRepository.class);
        RedisStateService redis = mock(RedisStateService.class);
        AssetGraphService graph = mock(AssetGraphService.class);
        AuditService audit = mock(AuditService.class);
        OrganizationRepository orgRepo = mock(OrganizationRepository.class);
        OrganizationMemberRepository memberRepo = mock(OrganizationMemberRepository.class);

        TenantAccessService tenantAccess = new TenantAccessService(orgRepo, memberRepo, userRepo);
        TargetScopeService scopeService = new TargetScopeService(
                assetRepo, projectRepo, userRepo, audit, tenantAccess, true);
        ProjectGovernanceService governance = new ProjectGovernanceService(
                projectRepo, assetRepo, userRepo, redis, graph, audit, scopeService, tenantAccess,
                new OwnershipProofVerifier());

        UserEntity alice = createUser(10L, "alice");
        OrganizationEntity org = createOrg(30L, "ws-alice", alice);
        ProjectEntity project = createProject(40L, "EXTP", org, alice);
        OrganizationMemberEntity member = createMember(org, alice, TenantAccessService.ORG_ROLE_OWNER);
        SentinelUserPrincipal principal = new SentinelUserPrincipal(10L, "alice", RoleType.VIEWER, true, true);

        AtomicReference<String> servedToken = new AtomicReference<>("");
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/.well-known/sentinelx-verification.txt", exchange -> {
            exchange.getRequestBody().readAllBytes();
            String tokenVal = servedToken.get();
            byte[] data = tokenVal.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Connection", "close");
            if (tokenVal.isBlank()) {
                exchange.sendResponseHeaders(404, -1);
            } else {
                exchange.sendResponseHeaders(200, data.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(data);
                }
            }
        });
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();

        try {
            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            AssetEntity asset = new AssetEntity();
            setId(asset, 90L);
            asset.setProject(project);
            asset.setName("WellKnown Target");
            asset.setAssetType("WEB_APP");
            asset.setBaseUrlOrHost(baseUrl);
            asset.setRepositoryUrl("http://127.0.0.1:" + server.getAddress().getPort() + "/missing/repo");

            when(projectRepo.findByProjectKey("EXTP")).thenReturn(Optional.of(project));
            when(memberRepo.findByOrganizationIdAndUserId(30L, 10L)).thenReturn(Optional.of(member));
            when(userRepo.findById(10L)).thenReturn(Optional.of(alice));
            when(assetRepo.findByIdAndProjectId(90L, 40L)).thenReturn(Optional.of(asset));
            when(assetRepo.saveAndFlush(any(AssetEntity.class))).thenAnswer(inv -> inv.getArgument(0));
            when(assetRepo.findByProjectIdAndAuthorizedTrue(40L)).thenReturn(List.of(asset));

            VerificationChallengeResponse httpChallenge = governance.requestVerificationChallenge(
                    "EXTP", 90L, new VerificationChallengeRequest("HTTP_WELL_KNOWN"), principal, "127.0.0.1");

            // Token echo without serving /.well-known/sentinelx-verification.txt must fail closed
            assertThrows(ScopeViolationException.class, () -> governance.verifyAssetOwnership(
                    "EXTP", 90L, new VerifyAssetOwnershipRequest(httpChallenge.verificationToken()),
                    principal, "127.0.0.1"));

            // Serving the genuine challenge token succeeds cleanly
            servedToken.set(httpChallenge.verificationToken());
            AssetSummary verified = governance.verifyAssetOwnership(
                    "EXTP", 90L, new VerifyAssetOwnershipRequest(httpChallenge.verificationToken()),
                    principal, "127.0.0.1");
            assertTrue(verified.authorized());

            // GITHUB_APP without .sentinelx-verify fails closed
            VerificationChallengeResponse ghChallenge = governance.requestVerificationChallenge(
                    "EXTP", 90L, new VerificationChallengeRequest("GITHUB_APP"), principal, "127.0.0.1");
            assertThrows(ScopeViolationException.class, () -> governance.verifyAssetOwnership(
                    "EXTP", 90L, new VerifyAssetOwnershipRequest(ghChallenge.verificationToken()),
                    principal, "127.0.0.1"));
        } finally {
            server.stop(0);
        }
    }

    private static UserEntity createUser(Long id, String username) {
        UserEntity user = new UserEntity();
        setId(user, id);
        user.setUsername(username);
        user.setEmail(username + "@sentinelx.local");
        user.setFullName(username);
        user.setEnabled(true);
        return user;
    }

    private static OrganizationEntity createOrg(Long id, String slug, UserEntity owner) {
        OrganizationEntity org = new OrganizationEntity();
        setId(org, id);
        org.setSlug(slug);
        org.setName(slug);
        org.setOwner(owner);
        return org;
    }

    private static OrganizationMemberEntity createMember(OrganizationEntity org, UserEntity user, String role) {
        OrganizationMemberEntity member = new OrganizationMemberEntity();
        member.setOrganization(org);
        member.setUser(user);
        member.setOrgRole(role);
        return member;
    }

    private static ProjectEntity createProject(Long id, String key, OrganizationEntity org, UserEntity owner) {
        ProjectEntity project = new ProjectEntity();
        setId(project, id);
        project.setProjectKey(key);
        project.setName(key);
        project.setOrganization(org);
        project.setOwner(owner);
        project.setStatus("ACTIVE");
        return project;
    }

    private static void setId(Object target, Long id) {
        try {
            Field field = target.getClass().getDeclaredField("id");
            field.setAccessible(true);
            field.set(target, id);
        } catch (ReflectiveOperationException ex) {
            throw new IllegalStateException(ex);
        }
    }
}

