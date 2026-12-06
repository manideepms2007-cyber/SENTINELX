package com.sentinelx.qa.api;

import java.util.List;
import java.util.Map;

/**
 * Contract specification used to verify REST status bands, JSON fields, types, and enums.
 */
public record ApiSchemaSpec(
        int expectedStatusMin,
        int expectedStatusMax,
        List<String> requiredFields,
        Map<String, String> fieldTypes,
        Map<String, List<String>> requiredEnums) {

    public ApiSchemaSpec(int expectedStatusMin, int expectedStatusMax, List<String> requiredFields) {
        this(expectedStatusMin, expectedStatusMax, requiredFields, Map.of(), Map.of());
    }
}
