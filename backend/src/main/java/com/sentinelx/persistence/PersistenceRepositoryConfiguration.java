package com.sentinelx.persistence;

import org.springframework.context.annotation.Configuration;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.data.mongodb.repository.config.EnableMongoRepositories;

/**
 * Explicitly binds Spring Data JPA and MongoDB repository scanning to dedicated packages.
 * Kept separate from {@code SentinelXApplication} so {@code @WebMvcTest} slices stay decoupled
 * from persistence auto-configuration while full runs avoid cross-store repository warnings.
 */
@Configuration(proxyBeanMethods = false)
@EnableJpaRepositories(basePackages = "com.sentinelx.persistence.repository")
@EnableMongoRepositories(basePackages = "com.sentinelx.persistence.mongo")
public class PersistenceRepositoryConfiguration {
}
