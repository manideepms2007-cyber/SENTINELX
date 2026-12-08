package com.sentinelx.qa.regression;

/**
 * Metadata and payload descriptor for an evidence artifact captured during QA execution.
 */
public record QaCollectedArtifact(
        String artifactType,
        String fileName,
        String contentType,
        String localPath,
        String inlineContent) {
}
