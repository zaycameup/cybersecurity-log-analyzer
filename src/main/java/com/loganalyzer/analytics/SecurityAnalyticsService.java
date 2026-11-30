package com.loganalyzer.analytics;

import com.loganalyzer.model.*;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Calculates authentication and incident analytics.
 */
public class SecurityAnalyticsService {

    private final Clock clock;

    public SecurityAnalyticsService() {
        this(Clock.systemUTC());
    }

    public SecurityAnalyticsService(Clock clock) {
        this.clock = Objects.requireNonNull(clock);
    }

    public SecurityAnalytics analyze(
            List<SecurityEvent> events,
            List<SecurityIncident> incidents
    ) {

        Objects.requireNonNull(events);
        Objects.requireNonNull(incidents);

        long successfulLogins = events.stream()
                .filter(SecurityEvent::isSuccessfulLogin)
                .count();

        long failedLogins = events.stream()
                .filter(SecurityEvent::isFailedLogin)
                .count();

        long invalidUsers = events.stream()
                .filter(SecurityEvent::invalidUser)
                .count();

        long uniqueIps = events.stream()
                .map(SecurityEvent::sourceIp)
                .distinct()
                .count();

        long uniqueUsernames = events.stream()
                .map(SecurityEvent::username)
                .distinct()
                .count();

        Set<String> eventIps = events.stream()
                .map(SecurityEvent::sourceIp)
                .collect(Collectors.toSet());

        long suspiciousIps = incidents.stream()
                .map(SecurityIncident::sourceIp)
                .filter(eventIps::contains)
                .distinct()
                .count();

        Instant firstEvent = events.stream()
                .map(SecurityEvent::timestamp)
                .min(Comparator.naturalOrder())
                .orElse(null);

        Instant lastEvent = events.stream()
                .map(SecurityEvent::timestamp)
                .max(Comparator.naturalOrder())
                .orElse(null);

        return new SecurityAnalytics(
                clock.instant(),
                firstEvent,
                lastEvent,
                events.size(),
                successfulLogins,
                failedLogins,
                invalidUsers,
                percentage(successfulLogins, events.size()),
                percentage(failedLogins, events.size()),
                uniqueIps,
                uniqueUsernames,
                suspiciousIps,
                percentage(suspiciousIps, uniqueIps),
                incidents.size(),
                calculateSeverityDistribution(incidents),
                calculateIncidentDistribution(incidents),
                calculateIpActivity(events, incidents),
                calculateAccountActivity(events),
                calculateHourlyActivity(events)
        );
    }

    private Map<Severity, Long> calculateSeverityDistribution(
            List<SecurityIncident> incidents
    ) {

        Map<Severity, Long> distribution =
                new EnumMap<>(Severity.class);

        for (Severity severity : Severity.values()) {
            distribution.put(severity, 0L);
        }

        for (SecurityIncident incident : incidents) {

            distribution.merge(
                    incident.severity(),
                    1L,
                    Long::sum
            );
        }

        return distribution;
    }

    private Map<IncidentType, Long> calculateIncidentDistribution(
            List<SecurityIncident> incidents
    ) {

        Map<IncidentType, Long> distribution =
                new EnumMap<>(IncidentType.class);

        for (IncidentType type : IncidentType.values()) {
            distribution.put(type, 0L);
        }

        for (SecurityIncident incident : incidents) {

            distribution.merge(
                    incident.incidentType(),
                    1L,
                    Long::sum
            );
        }

        return distribution;
    }

    private List<SecurityAnalytics.IpActivity> calculateIpActivity(
            List<SecurityEvent> events,
            List<SecurityIncident> incidents
    ) {

        Map<String, List<SecurityEvent>> groupedEvents =
                events.stream()
                        .collect(Collectors.groupingBy(
                                SecurityEvent::sourceIp
                        ));

        Map<String, Long> incidentCounts =
                incidents.stream()
                        .collect(Collectors.groupingBy(
                                SecurityIncident::sourceIp,
                                Collectors.counting()
                        ));

        List<SecurityAnalytics.IpActivity> results =
                new ArrayList<>();

        for (var entry : groupedEvents.entrySet()) {

            String ip = entry.getKey();

            List<SecurityEvent> ipEvents = entry.getValue();

            long successes = ipEvents.stream()
                    .filter(SecurityEvent::isSuccessfulLogin)
                    .count();

            long failures = ipEvents.stream()
                    .filter(SecurityEvent::isFailedLogin)
                    .count();

            long incidentCount =
                    incidentCounts.getOrDefault(ip, 0L);

            results.add(new SecurityAnalytics.IpActivity(
                    ip,
                    ipEvents.size(),
                    successes,
                    failures,
                    percentage(failures, ipEvents.size()),
                    incidentCount,
                    incidentCount > 0
            ));
        }

        results.sort(
                Comparator.comparingLong(
                        SecurityAnalytics.IpActivity::totalEvents
                ).reversed()
                        .thenComparing(
                                Comparator.comparingLong(
                                        SecurityAnalytics.IpActivity::failedLogins
                                ).reversed()
                        )
                        .thenComparing(
                                SecurityAnalytics.IpActivity::sourceIp
                        )
        );

        return results;
    }

    private List<SecurityAnalytics.AccountActivity>
    calculateAccountActivity(List<SecurityEvent> events) {

        Map<String, List<SecurityEvent>> groupedEvents =
                events.stream()
                        .collect(Collectors.groupingBy(
                                SecurityEvent::username
                        ));

        List<SecurityAnalytics.AccountActivity> results =
                new ArrayList<>();

        for (var entry : groupedEvents.entrySet()) {

            List<SecurityEvent> accountEvents =
                    entry.getValue();

            long successes = accountEvents.stream()
                    .filter(SecurityEvent::isSuccessfulLogin)
                    .count();

            long failures = accountEvents.stream()
                    .filter(SecurityEvent::isFailedLogin)
                    .count();

            long invalidUsers = accountEvents.stream()
                    .filter(SecurityEvent::invalidUser)
                    .count();

            results.add(new SecurityAnalytics.AccountActivity(
                    entry.getKey(),
                    accountEvents.size(),
                    successes,
                    failures,
                    invalidUsers,
                    percentage(failures, accountEvents.size())
            ));
        }

        results.sort(
                Comparator.comparingLong(
                        SecurityAnalytics.AccountActivity::failedLogins
                ).reversed()
                        .thenComparing(
                                Comparator.comparingLong(
                                        SecurityAnalytics.AccountActivity::totalEvents
                                ).reversed()
                        )
                        .thenComparing(
                                SecurityAnalytics.AccountActivity::username
                        )
        );

        return results;
    }

    private List<SecurityAnalytics.HourlyActivity>
    calculateHourlyActivity(List<SecurityEvent> events) {

        Map<Instant, List<SecurityEvent>> groupedEvents =
                events.stream()
                        .collect(Collectors.groupingBy(
                                event -> event.timestamp()
                                        .truncatedTo(ChronoUnit.HOURS),
                                TreeMap::new,
                                Collectors.toList()
                        ));

        List<SecurityAnalytics.HourlyActivity> results =
                new ArrayList<>();

        for (var entry : groupedEvents.entrySet()) {

            List<SecurityEvent> hourlyEvents =
                    entry.getValue();

            long successes = hourlyEvents.stream()
                    .filter(SecurityEvent::isSuccessfulLogin)
                    .count();

            long failures = hourlyEvents.stream()
                    .filter(SecurityEvent::isFailedLogin)
                    .count();

            results.add(new SecurityAnalytics.HourlyActivity(
                    entry.getKey(),
                    hourlyEvents.size(),
                    successes,
                    failures
            ));
        }

        return results;
    }

    private double percentage(long numerator, long denominator) {

        if (denominator == 0) {
            return 0.0;
        }

        return numerator * 100.0 / denominator;
    }
}