package com.sentinelx.common;

/**
 * Raised when an action targets an asset or host outside approved authorization scope.
 */
public class ScopeViolationException extends RuntimeException {

    public ScopeViolationException(String message) {
        super(message);
    }
}

