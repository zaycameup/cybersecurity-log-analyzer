package com.loganalyzer.model;

import java.util.List;

/**
 * Contains parsed security events and log ingestion statistics.
 */
public record LogReadResult(
        List<SecurityEvent> events,
        long totalLines,
        long skippedLines
) {

    public LogReadResult {
        events = List.copyOf(events);

        if (totalLines < 0 || skippedLines < 0) {
            throw new IllegalArgumentException(
                    "Line counts cannot be negative."
            );
        }

        if (events.size() + skippedLines != totalLines) {
            throw new IllegalArgumentException(
                    "Parsed and skipped counts must match total lines."
            );
        }
    }

    public long parsedLines() {
        return events.size();
    }

    public long successfulLogins() {
        return events.stream()
                .filter(SecurityEvent::isSuccessfulLogin)
                .count();
    }

    public long failedLogins() {
        return events.stream()
                .filter(SecurityEvent::isFailedLogin)
                .count();
    }

    public long invalidUserAttempts() {
        return events.stream()
                .filter(SecurityEvent::invalidUser)
                .count();
    }
}