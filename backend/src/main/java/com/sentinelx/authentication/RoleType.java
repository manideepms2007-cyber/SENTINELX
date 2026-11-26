package com.sentinelx.authentication;

/**
 * Canonical SentinelX RBAC roles enforced across Control Plane endpoints (wired in Phase 3).
 */
public enum RoleType {
    ADMINISTRATOR("Full platform governance, allowlist approval, and user management"),
    SECURITY_ANALYST("Execute authorized security scans, triage vulnerabilities, and review AI signals"),
    QA_ENGINEER("Manage automated UI/API/regression suites and inspect test execution artifacts"),
    VIEWER("Read-only access to dashboards, metrics, and published reports");

    private final String description;

    RoleType(String description) {
        this.description = description;
    }

    public String getDescription() {
        return description;
    }
}

