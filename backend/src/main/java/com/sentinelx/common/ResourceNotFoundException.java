package com.sentinelx.common;

/**
 * Raised when a requested entity or resource does not exist.
 */
public class ResourceNotFoundException extends RuntimeException {

    public ResourceNotFoundException(String message) {
        super(message);
    }
}
