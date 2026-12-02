package com.sentinelx.persistence.mongo;

import java.util.Optional;
import org.springframework.data.mongodb.repository.MongoRepository;

public interface ScanMetadataMongoRepository extends MongoRepository<ScanMetadataDocument, String> {
    Optional<ScanMetadataDocument> findByScanId(Long scanId);
}
