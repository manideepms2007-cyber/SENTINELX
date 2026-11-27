package com.sentinelx.common;

/**
 * Raised when attempting to create a duplicate or conflicting domain resource.
 */
public class ConflictException extends RuntimeException {

    public ConflictException(String message) {
        super(message);
    }
}
