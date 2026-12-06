# API Gateway Module Boundary

In the modular monolith architecture, gateway responsibilities live in `com.sentinelx.apigateway` (`CorrelationIdFilter`, `CorsConfig`, and HTTP request validation filters).

If traffic or isolation later justifies splitting into a dedicated gateway service (e.g., Spring Cloud Gateway), `routes-spec.yaml` defines the externalized route map.

