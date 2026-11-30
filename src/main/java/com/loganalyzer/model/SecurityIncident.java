package com.loganalyzer.model;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Represents a potential security threat identified by
 * the detection engine.
 */
public record SecurityIncident(
        IncidentType incidentType,
        Severity severity,
        String sourceIp,
        Instant firstSeen,
        Instant lastSeen,
        Set<String> targetedUsers,
        List<SecurityEvent> evidence,
        String description
) {

    public SecurityIncident {

        Objects.requireNonNull(incidentType);
        Objects.requireNonNull(severity);
        Objects.requireNonNull(firstSeen);
        Objects.requireNonNull(lastSeen);

        if (sourceIp == null || sourceIp.isBlank()) {
            throw new IllegalArgumentException(
                    "Source IP is required."
            );
        }

        if (description == null || description.isBlank()) {
            throw new IllegalArgumentException(
                    "Incident description is required."
            );
        }

        if (lastSeen.isBefore(firstSeen)) {
            throw new IllegalArgumentException(
                    "Last seen cannot precede first seen."
            );
        }

        targetedUsers = Set.copyOf(targetedUsers);
        evidence = List.copyOf(evidence);

        if (evidence.isEmpty() || targetedUsers.isEmpty()) {
            throw new IllegalArgumentException(
                    "Incident evidence and targeted users are required."
            );
        }

        for (SecurityEvent event : evidence) {

            if (!sourceIp.equals(event.sourceIp())) {
                throw new IllegalArgumentException(
                        "Evidence must belong to the incident source IP."
                );
            }

            if (event.timestamp().isBefore(firstSeen)
                    || event.timestamp().isAfter(lastSeen)) {

                throw new IllegalArgumentException(
                        "Evidence timestamp is outside the incident window."
                );
            }

            if (!targetedUsers.contains(event.username())) {
                throw new IllegalArgumentException(
                        "Evidence username must be included in targeted users."
                );
            }
        }
    }

    public int eventCount() {
        return evidence.size();
    }

    public long failedAttempts() {
        return evidence.stream()
                .filter(SecurityEvent::isFailedLogin)
                .count();
    }

    public long successfulAttempts() {
        return evidence.stream()
                .filter(SecurityEvent::isSuccessfulLogin)
                .count();
    }
}