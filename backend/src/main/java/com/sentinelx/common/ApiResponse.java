package com.sentinelx.common;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.time.Instant;
import org.slf4j.MDC;

/**
 * Standard API response envelope shared across all SentinelX REST endpoints.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record ApiResponse<T>(
        boolean success,
        T data,
        String errorCode,
        String message,
        Instant timestamp,
        String correlationId) {

    public static <T> ApiResponse<T> ok(T data) {
        return new ApiResponse<>(
                true,
                data,
                null,
                null,
                Instant.now(),
                MDC.get("correlationId"));
    }

    public static ApiResponse<Void> error(String errorCode, String message) {
        return new ApiResponse<>(
                false,
                null,
                errorCode,
                message,
                Instant.now(),
                MDC.get("correlationId"));
    }
}

