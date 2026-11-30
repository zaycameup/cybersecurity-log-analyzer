package com.loganalyzer.model;

import java.util.Set;

/**
 * Aggregated security information for a suspicious IP address.
 */
public record SuspiciousIpSummary(
        String sourceIp,
        long totalEvents,
        long failedLogins,
        long successfulLogins,
        int incidentCount,
        Severity highestSeverity,
        Set<String> targetedUsers
) {

    public SuspiciousIpSummary {
        targetedUsers = Set.copyOf(targetedUsers);
    }

    public double failureRate() {

        if (totalEvents == 0) {
            return 0.0;
        }

        return failedLogins * 100.0 / totalEvents;
    }
}