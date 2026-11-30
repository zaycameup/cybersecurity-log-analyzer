package com.loganalyzer.model;

import java.time.Instant;
import java.util.Objects;

/**
 * Represents a structured SSH authentication event.
 *
 * Security events are immutable after creation.
 */
public record SecurityEvent(
        Instant timestamp,
        String hostname,
        int processId,
        EventType eventType,
        String authenticationMethod,
        String username,
        String sourceIp,
        int sourcePort,
        boolean invalidUser,
        String rawLog
) {

    public SecurityEvent {
        Objects.requireNonNull(timestamp, "Timestamp is required.");
        Objects.requireNonNull(eventType, "Event type is required.");

        validateText(hostname, "Hostname");
        validateText(authenticationMethod, "Authentication method");
        validateText(username, "Username");
        validateText(sourceIp, "Source IP");
        validateText(rawLog, "Raw log");

        if (processId <= 0) {
            throw new IllegalArgumentException(
                    "Process ID must be greater than zero."
            );
        }

        if (sourcePort < 1 || sourcePort > 65535) {
            throw new IllegalArgumentException(
                    "Source port must be between 1 and 65535."
            );
        }

        if (invalidUser && eventType == EventType.SUCCESSFUL_LOGIN) {
            throw new IllegalArgumentException(
                    "An invalid user cannot have a successful login."
            );
        }
    }

    private static void validateText(String value, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(
                    fieldName + " must not be empty."
            );
        }
    }

    public boolean isSuccessfulLogin() {
        return eventType == EventType.SUCCESSFUL_LOGIN;
    }

    public boolean isFailedLogin() {
        return eventType == EventType.FAILED_LOGIN;
    }
}