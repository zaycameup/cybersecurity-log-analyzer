package com.loganalyzer.model;

/**
 * Represents cumulative statistics stored in the database.
 */
public record DatabaseStatistics(
        long totalEvents,
        long successfulLogins,
        long failedLogins,
        long invalidUserAttempts,
        long uniqueSourceIps,
        long totalIncidents,
        long lowIncidents,
        long mediumIncidents,
        long highIncidents,
        long criticalIncidents,
        long totalEvidenceLinks
) {
}