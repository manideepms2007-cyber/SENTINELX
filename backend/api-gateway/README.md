# API Gateway Module Boundary

In the initial modular monolith architecture, gateway responsibilities live in `com.sentinelx.apigateway` (`CorrelationIdFilter`, `CorsConfig`, and rate-limiting filters added in Phase 3/6).

If traffic or isolation later justifies splitting into a dedicated gateway service (e.g., Spring Cloud Gateway), `routes-spec.yaml` defines the externalized route map.

