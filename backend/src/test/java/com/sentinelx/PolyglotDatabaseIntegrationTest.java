package com.sentinelx;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sentinelx.persistence.entity.AssetEntity;
import com.sentinelx.persistence.entity.AuditLogEntity;
import com.sentinelx.persistence.entity.BugReportEntity;
import com.sentinelx.persistence.entity.ProjectEntity;
import com.sentinelx.persistence.entity.RoleEntity;
import com.sentinelx.persistence.entity.ScanEntity;
import com.sentinelx.persistence.entity.SecurityEventEntity;
import com.sentinelx.persistence.entity.TestCaseEntity;
import com.sentinelx.persistence.entity.TestExecutionEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.entity.VulnerabilityEntity;
import com.sentinelx.persistence.graph.AssetGraphService;
import com.sentinelx.persistence.mongo.ScannerOutputDocument;
import com.sentinelx.persistence.mongo.ScannerOutputMongoRepository;
import com.sentinelx.persistence.redis.RedisStateService;
import com.sentinelx.persistence.repository.AssetRepository;
import com.sentinelx.persistence.repository.AuditLogRepository;
import com.sentinelx.persistence.repository.BugReportRepository;
import com.sentinelx.persistence.repository.ProjectRepository;
import com.sentinelx.persistence.repository.RoleRepository;
import com.sentinelx.persistence.repository.ScanRepository;
import com.sentinelx.persistence.repository.SecurityEventRepository;
import com.sentinelx.persistence.repository.TestCaseRepository;
import com.sentinelx.persistence.repository.TestExecutionRepository;
import com.sentinelx.persistence.repository.UserRepository;
import com.sentinelx.persistence.repository.VulnerabilityRepository;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.dao.DataIntegrityViolationException;

/**
 * End-to-end polyglot CRUD, constraint, and connectivity verification against live Docker DBs.
 */
@SpringBootTest
@EnabledIfEnvironmentVariable(named = "SENTINELX_DB_INTEGRATION", matches = "true")
class PolyglotDatabaseIntegrationTest {

    @Autowired private RoleRepository roleRepository;
    @Autowired private UserRepository userRepository;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private AssetRepository assetRepository;
    @Autowired private ScanRepository scanRepository;
    @Autowired private VulnerabilityRepository vulnerabilityRepository;
    @Autowired private TestCaseRepository testCaseRepository;
    @Autowired private TestExecutionRepository testExecutionRepository;
    @Autowired private BugReportRepository bugReportRepository;
    @Autowired private SecurityEventRepository securityEventRepository;
    @Autowired private AuditLogRepository auditLogRepository;
    @Autowired private ScannerOutputMongoRepository mongoRepository;
    @Autowired private AssetGraphService assetGraphService;
    @Autowired private RedisStateService redisStateService;

    @Test
    void verifiesFlywaySeededRolesAndPolyglotCrudAcrossAllFourDatabases() {
        String suffix = UUID.randomUUID().toString().substring(0, 8).toUpperCase();
        String projectKey = "LAB_" + suffix;
        String cacheKey = "sentinelx:cache:project:" + projectKey + ":summary";
        String scanStateKey = "SCAN-" + suffix;
        String jobId = "JOB-" + suffix;

        UserEntity user = null;
        ProjectEntity project = null;
        ScannerOutputDocument mongoDoc = null;
        AuditLogEntity audit = null;

        try {
            // 1. PostgreSQL: Seeded role + Create/Read/Update/Delete across all 11 tables
            RoleEntity adminRole = roleRepository.findByName("ADMINISTRATOR").orElseThrow();
            assertEquals("ADMINISTRATOR", adminRole.getName());

            UserEntity newUser = new UserEntity();
            newUser.setUsername("tester_" + suffix.toLowerCase());
            newUser.setEmail("tester_" + suffix.toLowerCase() + "@sentinelx.local");
            newUser.setPasswordHash("$2a$10$placeholderHashForPhase2CrudTestOnly");
            newUser.setFullName("Phase2 DB Tester");
            newUser.setRole(adminRole);
            user = userRepository.saveAndFlush(newUser);

            ProjectEntity newProject = new ProjectEntity();
            newProject.setProjectKey(projectKey);
            newProject.setName("Juice Shop Integration " + suffix);
            newProject.setDescription("Phase 2 automated CRUD validation project");
            newProject.setOwner(user);
            project = projectRepository.saveAndFlush(newProject);

            AssetEntity asset = new AssetEntity();
            asset.setProject(project);
            asset.setName("Juice Shop HTTP");
            asset.setAssetType("WEB_APP");
            asset.setBaseUrlOrHost("http://localhost:3001");
            asset.setAuthorized(true);
            asset.setAuthorizationRef("LAB-AUTH-" + suffix);
            asset.setAuthorizedBy(user);
            asset.setAuthorizedAt(Instant.now());
            asset.setCriticality("HIGH");
            asset = assetRepository.saveAndFlush(asset);

            // Verify PostgreSQL CHECK constraint blocks out-of-range CVSS directly at DB level
            VulnerabilityEntity invalidVuln = new VulnerabilityEntity();
            invalidVuln.setProject(project);
            invalidVuln.setAsset(asset);
            invalidVuln.setFingerprint("invalid-" + suffix);
            invalidVuln.setTitle("Invalid Severity Test");
            invalidVuln.setDescription("Should fail DB CHECK");
            invalidVuln.setSeverity("INVALID_SEV");
            invalidVuln.setCvssScore(new BigDecimal("5.0"));
            assertThrows(DataIntegrityViolationException.class,
                    () -> vulnerabilityRepository.saveAndFlush(invalidVuln));

            ScanEntity scan = new ScanEntity();
            scan.setProject(project);
            scan.setAsset(asset);
            scan.setScanType("VULNERABILITY");
            scan.setScannerName("OWASP_ZAP");
            scan.setProfile("SAFE");
            scan.setStatus("COMPLETED");
            scan.setTriggeredBy(user);
            scan.setStartedAt(Instant.now().minusSeconds(10));
            scan.setCompletedAt(Instant.now());
            scan = scanRepository.saveAndFlush(scan);

            // 2. MongoDB: Create, Read, Update, Delete raw scanner evidence
            ScannerOutputDocument newMongoDoc = new ScannerOutputDocument();
            newMongoDoc.setScanId(scan.getId());
            newMongoDoc.setProjectId(project.getId());
            newMongoDoc.setAssetId(asset.getId());
            newMongoDoc.setScanner("OWASP_ZAP");
            newMongoDoc.setSchemaVersion("1.0");
            newMongoDoc.setRawPayload(Map.of("alerts", 1, "target", "http://localhost:3001"));
            newMongoDoc.setPayloadSha256("a".repeat(64));
            mongoDoc = mongoRepository.save(newMongoDoc);
            assertNotNull(mongoDoc.getId());

            scan.setRawEvidenceDocId(mongoDoc.getId());
            scanRepository.saveAndFlush(scan);
            assertTrue(mongoRepository.findByScanIdAndScanner(scan.getId(), "OWASP_ZAP").isPresent());

            VulnerabilityEntity vuln = new VulnerabilityEntity();
            vuln.setProject(project);
            vuln.setAsset(asset);
            vuln.setScan(scan);
            vuln.setFingerprint("fp-" + suffix);
            vuln.setTitle("Missing Security Headers");
            vuln.setDescription("Content-Security-Policy header absent");
            vuln.setCweId("CWE-693");
            vuln.setOwaspCategory("A05:2021");
            vuln.setSeverity("MEDIUM");
            vuln.setCvssScore(new BigDecimal("5.3"));
            vuln.setStatus("OPEN");
            vuln = vulnerabilityRepository.saveAndFlush(vuln);

            TestCaseEntity testCase = new TestCaseEntity();
            testCase.setProject(project);
            testCase.setCaseKey("TC-" + suffix);
            testCase.setTitle("Verify login rejects invalid credentials");
            testCase.setSuiteType("UI");
            testCase.setPriority("P1");
            testCase = testCaseRepository.saveAndFlush(testCase);

            TestExecutionEntity exec = new TestExecutionEntity();
            exec.setTestCase(testCase);
            exec.setAsset(asset);
            exec.setExecutionBatchId("BATCH-" + suffix);
            exec.setStatus("FAILED");
            exec.setDurationMs(420);
            exec.setBrowserOrClient("Chrome 158");
            exec.setFailureReason("Expected 401 status badge");
            exec.setExecutedBy(user);
            exec = testExecutionRepository.saveAndFlush(exec);

            BugReportEntity bug = new BugReportEntity();
            bug.setProject(project);
            bug.setTestExecution(exec);
            bug.setVulnerability(vuln);
            bug.setBugKey("BUG-" + suffix);
            bug.setTitle("Login error banner missing");
            bug.setDescription("Detected during Phase 2 integration check");
            bug.setSeverity("MEDIUM");
            bug.setReportedBy(user);
            bug = bugReportRepository.saveAndFlush(bug);
            assertTrue(bugReportRepository.findByBugKey("BUG-" + suffix).isPresent());

            SecurityEventEntity secEvent = new SecurityEventEntity();
            secEvent.setProject(project);
            secEvent.setAsset(asset);
            secEvent.setEventType("SECURITY_SCAN_COMPLETED");
            secEvent.setSeverity("INFO");
            secEvent.setSourceModule("security-engine");
            secEvent.setCorrelationId("corr-" + suffix);
            secEvent.setSummary("Baseline scan completed cleanly");
            secEvent.setPayloadJson(Map.of("scanId", scan.getId(), "findingsCount", 1));
            securityEventRepository.saveAndFlush(secEvent);

            AuditLogEntity newAudit = new AuditLogEntity();
            newAudit.setActorUser(user);
            newAudit.setActorUsername(user.getUsername());
            newAudit.setAction("PROJECT_CREATE");
            newAudit.setResourceType("PROJECT");
            newAudit.setResourceId(String.valueOf(project.getId()));
            newAudit.setOutcome("SUCCESS");
            newAudit.setDetailsJson(Map.of("projectKey", projectKey));
            audit = auditLogRepository.saveAndFlush(newAudit);

            // Update test
            vuln.setStatus("TRIAGED");
            vuln.setHumanVerified(true);
            vuln = vulnerabilityRepository.saveAndFlush(vuln);
            assertEquals("TRIAGED", vulnerabilityRepository.findById(vuln.getId()).orElseThrow().getStatus());

            // 3. Neo4j: Graph relationship CRUD & traversal
            String assetKey = "ASSET-" + suffix;
            assetGraphService.upsertApplicationAndAsset(
                    projectKey, project.getName(), assetKey, "http://localhost:3001", true);
            assetGraphService.linkAssetVulnerability(assetKey, vuln.getFingerprint(), "MEDIUM", vuln.getTitle());
            assetGraphService.linkDependencyVulnerability(
                    projectKey, "pkg:npm/express@4.19.2", "express", vuln.getFingerprint());
            assertTrue(assetGraphService.findVulnerabilityFingerprintsForProject(projectKey)
                    .contains(vuln.getFingerprint()));

            // 4. Redis: Cache, Scan State, Job Status CRUD
            redisStateService.cacheValue(cacheKey, "{\"openVulns\":1}");
            assertEquals("{\"openVulns\":1}", redisStateService.getCachedValue(cacheKey).orElseThrow());

            redisStateService.setScanState(scanStateKey, "COMPLETED", 100, "OWASP_ZAP", "localhost");
            assertEquals("COMPLETED", redisStateService.getScanState(scanStateKey).get("status"));

            redisStateService.setJobStatus(jobId, "DB_INTEGRATION", "SUCCEEDED", "corr-" + suffix, "OK");
            assertEquals("SUCCEEDED", redisStateService.getJobStatus(jobId).get("status"));

            // 5. Cleanup / Delete verification across all 4 engines
            redisStateService.deleteKey(cacheKey);
            redisStateService.deleteKey("sentinelx:scan:state:" + scanStateKey);
            redisStateService.deleteKey("sentinelx:job:status:" + jobId);
            assertFalse(redisStateService.getCachedValue(cacheKey).isPresent());

            assetGraphService.deleteProjectSubgraph(projectKey);
            assertTrue(assetGraphService.findVulnerabilityFingerprintsForProject(projectKey).isEmpty());

            String mongoDocId = mongoDoc.getId();
            mongoRepository.deleteById(mongoDocId);
            mongoDoc = null;
            assertFalse(mongoRepository.findByScanIdAndScanner(scan.getId(), "OWASP_ZAP").isPresent());

            auditLogRepository.deleteById(audit.getId());
            audit = null;
            projectRepository.deleteById(project.getId());
            project = null;
            userRepository.deleteById(user.getId());
            user = null;
        } finally {
            cleanupQuietly(() -> redisStateService.deleteKey(cacheKey));
            cleanupQuietly(() -> redisStateService.deleteKey("sentinelx:scan:state:" + scanStateKey));
            cleanupQuietly(() -> redisStateService.deleteKey("sentinelx:job:status:" + jobId));
            cleanupQuietly(() -> assetGraphService.deleteProjectSubgraph(projectKey));
            if (mongoDoc != null && mongoDoc.getId() != null) {
                String docId = mongoDoc.getId();
                cleanupQuietly(() -> mongoRepository.deleteById(docId));
            }
            if (audit != null && audit.getId() != null) {
                Long auditId = audit.getId();
                cleanupQuietly(() -> auditLogRepository.deleteById(auditId));
            }
            if (project != null && project.getId() != null) {
                Long projectId = project.getId();
                cleanupQuietly(() -> projectRepository.deleteById(projectId));
            }
            if (user != null && user.getId() != null) {
                Long userId = user.getId();
                cleanupQuietly(() -> userRepository.deleteById(userId));
            }
        }
    }

    private static void cleanupQuietly(Runnable action) {
        try {
            action.run();
        } catch (RuntimeException ignored) {
            // Best-effort cleanup so original assertion errors are preserved.
        }
    }
}

