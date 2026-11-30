package com.loganalyzer.model;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Immutable representation of calculated security analytics.
 */
public record SecurityAnalytics(
        Instant generatedAt,
        Instant firstEvent,
        Instant lastEvent,
        long totalEvents,
        long successfulLogins,
        long failedLogins,
        long invalidUserAttempts,
        double successRate,
        double failureRate,
        long uniqueSourceIps,
        long uniqueUsernames,
        long suspiciousIpCount,
        double suspiciousIpRate,
        long totalIncidents,
        Map<Severity, Long> severityDistribution,
        Map<IncidentType, Long> incidentDistribution,
        List<IpActivity> ipActivity,
        List<AccountActivity> accountActivity,
        List<HourlyActivity> hourlyActivity
) {

    public SecurityAnalytics {

        severityDistribution = Map.copyOf(severityDistribution);
        incidentDistribution = Map.copyOf(incidentDistribution);

        ipActivity = List.copyOf(ipActivity);
        accountActivity = List.copyOf(accountActivity);
        hourlyActivity = List.copyOf(hourlyActivity);
    }

    /**
     * Authentication activity associated with an IP address.
     */
    public record IpActivity(
            String sourceIp,
            long totalEvents,
            long successfulLogins,
            long failedLogins,
            double failureRate,
            long incidentCount,
            boolean suspicious
    ) {
    }

    /**
     * Authentication activity associated with a username.
     */
    public record AccountActivity(
            String username,
            long totalEvents,
            long successfulLogins,
            long failedLogins,
            long invalidUserAttempts,
            double failureRate
    ) {
    }

    /**
     * Authentication activity grouped into UTC hourly intervals.
     */
    public record HourlyActivity(
            Instant hour,
            long totalEvents,
            long successfulLogins,
            long failedLogins
    ) {
    }
}