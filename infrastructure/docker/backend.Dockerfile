# Multi-stage non-root Java 21 Spring Boot Control Plane + QA Engine build
FROM maven:3.9.9-eclipse-temurin-21 AS builder

WORKDIR /workspace
COPY infrastructure ./infrastructure
COPY qa-engine ./qa-engine
COPY backend ./backend

RUN mvn -B -f qa-engine/pom.xml install -DskipTests \
    && mvn -B -f backend/pom.xml package -DskipTests

FROM eclipse-temurin:21-jre-jammy AS runtime

RUN groupadd -g 10001 sentinelx \
    && useradd -m -u 10001 -g 10001 -s /usr/sbin/nologin sentinelx \
    && mkdir -p /app/reports/qa/screenshots /app/reports/qa/traces \
    && chown -R 10001:10001 /app

WORKDIR /app
COPY --from=builder --chown=10001:10001 /workspace/backend/target/sentinelx-backend-*.jar /app/app.jar

USER 10001:10001
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --retries=5 \
  CMD curl -fsS http://127.0.0.1:8080/actuator/health >/dev/null || exit 1

ENTRYPOINT ["java", "-XX:+UseContainerSupport", "-XX:MaxRAMPercentage=75.0", "-jar", "/app/app.jar"]
