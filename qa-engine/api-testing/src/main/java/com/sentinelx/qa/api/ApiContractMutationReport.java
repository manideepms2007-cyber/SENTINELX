package com.sentinelx.qa.api;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;

/**
 * Consolidated OpenAPI schema validation, boundary-value, and safe API mutation testing report.
 */
public record ApiContractMutationReport(
        String specUrl,
        String openApiVersion,
        int endpointsDiscovered,
        int endpointsValidated,
        int schemaViolationCount,
        int mutationsExecuted,
        int mutationsKilled,
        int mutationsSurvived,
        int unhandled5xxCount,
        long durationMs,
        boolean passed,
        List<String> violations,
        List<String> mutationOutcomes,
        List<String> sampleCurlCommands,
        String summary) {

    private static final ObjectMapper JSON = new ObjectMapper();

    public double mutationKillRatePercent() {
        if (mutationsExecuted <= 0) {
            return 100.0;
        }
        return Math.round((mutationsKilled * 1000.0) / mutationsExecuted) / 10.0;
    }

    public String toJson() {
        try {
            return JSON.writerWithDefaultPrettyPrinter().writeValueAsString(this);
        } catch (JsonProcessingException ex) {
            return "{\"error\":\"" + ex.getMessage() + "\"}";
        }
    }
}
