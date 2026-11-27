package com.sentinelx;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sentinelx.persistence.entity.AssetEntity;
import com.sentinelx.persistence.entity.ProjectEntity;
import com.sentinelx.persistence.entity.RoleEntity;
import com.sentinelx.persistence.entity.UserEntity;
import com.sentinelx.persistence.entity.VulnerabilityEntity;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import java.math.BigDecimal;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class DomainValidationUnitTest {

    private static Validator validator;

    @BeforeAll
    static void setupValidator() {
        validator = Validation.buildDefaultValidatorFactory().getValidator();
    }

    @Test
    void authorizedAssetWithoutAuthorizationReferenceFailsValidation() {
        RoleEntity role = new RoleEntity();
        role.setName("ADMINISTRATOR");
        role.setDescription("Admin");

        UserEntity owner = new UserEntity();
        owner.setUsername("secadmin");
        owner.setEmail("secadmin@sentinelx.local");
        owner.setPasswordHash("bcrypt_placeholder_hash");
        owner.setFullName("Sec Admin");
        owner.setRole(role);

        ProjectEntity project = new ProjectEntity();
        project.setProjectKey("JUICE_SHOP");
        project.setName("OWASP Juice Shop");
        project.setOwner(owner);

        AssetEntity asset = new AssetEntity();
        asset.setProject(project);
        asset.setName("Juice Shop Web");
        asset.setAssetType("WEB_APP");
        asset.setBaseUrlOrHost("http://localhost:3001");
        asset.setAuthorized(true);
        asset.setAuthorizationRef("   ");

        assertFalse(validator.validate(asset).isEmpty());

        asset.setAuthorizationRef("AUTH-LAB-2026-001");
        assertTrue(validator.validate(asset).isEmpty());
    }

    @Test
    void vulnerabilityRejectsOutOfRangeCvssScore() {
        RoleEntity role = new RoleEntity();
        role.setName("SECURITY_ANALYST");
        role.setDescription("Analyst");

        UserEntity owner = new UserEntity();
        owner.setUsername("analyst1");
        owner.setEmail("analyst@sentinelx.local");
        owner.setPasswordHash("bcrypt_placeholder_hash");
        owner.setFullName("Analyst One");
        owner.setRole(role);

        ProjectEntity project = new ProjectEntity();
        project.setProjectKey("LAB_API");
        project.setName("Lab API");
        project.setOwner(owner);

        AssetEntity asset = new AssetEntity();
        asset.setProject(project);
        asset.setName("API");
        asset.setAssetType("REST_API");
        asset.setBaseUrlOrHost("http://localhost:8080");
        asset.setAuthorized(false);

        VulnerabilityEntity vuln = new VulnerabilityEntity();
        vuln.setProject(project);
        vuln.setAsset(asset);
        vuln.setFingerprint("fp-001");
        vuln.setTitle("Test Finding");
        vuln.setDescription("Sample");
        vuln.setSeverity("HIGH");
        vuln.setCvssScore(new BigDecimal("10.5"));

        assertFalse(validator.validate(vuln).isEmpty());

        vuln.setCvssScore(new BigDecimal("8.2"));
        assertTrue(validator.validate(vuln).isEmpty());
    }
}

