# Authentication & Authorization Module Boundary

In the modular monolith, authentication domain models and security controls live in `com.sentinelx.authentication` (`RoleType`, password hashing, HS256 JWT issuance/refresh rotation, account lockout, scoped API keys, and RBAC enforcement).

