package com.sentinelx.persistence.mongo;

import java.util.Optional;
import org.springframework.data.mongodb.repository.MongoRepository;

public interface ScannerOutputMongoRepository extends MongoRepository<ScannerOutputDocument, String> {
    Optional<ScannerOutputDocument> findByScanIdAndScanner(Long scanId, String scanner);
}

