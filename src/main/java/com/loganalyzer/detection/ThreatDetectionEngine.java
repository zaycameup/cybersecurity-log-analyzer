package com.loganalyzer.detection;

import com.loganalyzer.model.*;

import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Rule-based detection engine for suspicious authentication activity.
 */
public class ThreatDetectionEngine {

    private final DetectionConfig config;

    public ThreatDetectionEngine() {
        this(DetectionConfig.defaults());
    }

    public ThreatDetectionEngine(DetectionConfig config) {
        this.config = Objects.requireNonNull(config);
    }

    /**
     * Analyzes security events and returns detected incidents.
     */
    public List<SecurityIncident> detect(
            List<SecurityEvent> events
    ) {

        Objects.requireNonNull(events);

        Map<String, List<SecurityEvent>> eventsByIp =
                events.stream()
                        .sorted(Comparator.comparing(
                                SecurityEvent::timestamp
                        ))
                        .collect(Collectors.groupingBy(
                                SecurityEvent::sourceIp
                        ));

        List<SecurityIncident> incidents = new ArrayList<>();

        for (List<SecurityEvent> ipEvents : eventsByIp.values()) {

            incidents.addAll(detectBruteForce(ipEvents));

            incidents.addAll(detectMultipleAccountTargeting(ipEvents));

            incidents.addAll(detectSuccessAfterFailure(ipEvents));
        }

        incidents.sort(
                Comparator.comparing(SecurityIncident::severity)
                        .reversed()
                        .thenComparing(SecurityIncident::firstSeen)
                        .thenComparing(SecurityIncident::sourceIp)
                        .thenComparing(SecurityIncident::incidentType)
        );

        return List.copyOf(incidents);
    }

    /**
     * Detects repeated failed authentication attempts
     * within a rolling time window.
     */
    private List<SecurityIncident> detectBruteForce(
            List<SecurityEvent> events
    ) {

        List<SecurityIncident> incidents = new ArrayList<>();

        Deque<SecurityEvent> window = new ArrayDeque<>();

        for (SecurityEvent event : events) {

            if (!event.isFailedLogin()) {
                continue;
            }

            removeExpiredEvents(window, event.timestamp());

            window.addLast(event);

            if (window.size() >= config.bruteForceThreshold()) {

                incidents.add(createIncident(
                        IncidentType.BRUTE_FORCE,
                        Severity.HIGH,
                        new ArrayList<>(window),
                        window.size()
                                + " failed authentication attempts "
                                + "within the configured detection window."
                ));

                window.clear();
            }
        }

        return incidents;
    }

    /**
     * Detects failed authentication attempts against
     * multiple distinct usernames.
     */
    private List<SecurityIncident> detectMultipleAccountTargeting(
            List<SecurityEvent> events
    ) {

        List<SecurityIncident> incidents = new ArrayList<>();

        Deque<SecurityEvent> window = new ArrayDeque<>();

        for (SecurityEvent event : events) {

            if (!event.isFailedLogin()) {
                continue;
            }

            removeExpiredEvents(window, event.timestamp());

            window.addLast(event);

            Set<String> usernames = window.stream()
                    .map(SecurityEvent::username)
                    .collect(Collectors.toSet());

            if (usernames.size() >= config.multipleAccountThreshold()) {

                incidents.add(createIncident(
                        IncidentType.MULTIPLE_ACCOUNT_TARGETING,
                        Severity.MEDIUM,
                        new ArrayList<>(window),
                        "Failed authentication attempts targeted "
                                + usernames.size()
                                + " distinct usernames."
                ));

                window.clear();
            }
        }

        return incidents;
    }

    /**
     * Detects successful authentication following failures
     * against the same hostname and username from the same IP.
     */
    private List<SecurityIncident> detectSuccessAfterFailure(
            List<SecurityEvent> events
    ) {

        List<SecurityIncident> incidents = new ArrayList<>();

        Map<AccountKey, Deque<SecurityEvent>> failuresByAccount =
                new HashMap<>();

        for (SecurityEvent event : events) {

            AccountKey account = new AccountKey(
                    event.hostname(),
                    event.username()
            );

            Deque<SecurityEvent> failures =
                    failuresByAccount.computeIfAbsent(
                            account,
                            key -> new ArrayDeque<>()
                    );

            removeExpiredEvents(failures, event.timestamp());

            if (event.isFailedLogin()) {

                failures.addLast(event);

            } else if (event.isSuccessfulLogin()) {

                List<SecurityEvent> evidence = failures.stream()
                        .filter(failure -> failure.timestamp()
                                .isBefore(event.timestamp()))
                        .collect(Collectors.toCollection(
                                ArrayList::new
                        ));

                if (evidence.size()
                        >= config.successAfterFailureThreshold()) {

                    int failureCount = evidence.size();

                    evidence.add(event);

                    Severity severity =
                            failureCount >= config.bruteForceThreshold()
                                    ? Severity.CRITICAL
                                    : Severity.MEDIUM;

                    incidents.add(createIncident(
                            IncidentType.SUCCESS_AFTER_FAILURE,
                            severity,
                            evidence,
                            "Successful authentication for "
                                    + event.username()
                                    + " following "
                                    + failureCount
                                    + " failed attempts."
                    ));
                }

                failures.clear();
            }
        }

        return incidents;
    }

    /**
     * Removes events outside the rolling detection window.
     * Events exactly on the boundary remain eligible.
     */
    private void removeExpiredEvents(
            Deque<SecurityEvent> window,
            Instant currentTimestamp
    ) {

        Instant cutoff = currentTimestamp.minus(
                config.detectionWindow()
        );

        while (!window.isEmpty()
                && window.peekFirst().timestamp().isBefore(cutoff)) {

            window.removeFirst();
        }
    }

    private SecurityIncident createIncident(
            IncidentType type,
            Severity severity,
            List<SecurityEvent> evidence,
            String description
    ) {

        Set<String> usernames = evidence.stream()
                .map(SecurityEvent::username)
                .collect(Collectors.toSet());

        return new SecurityIncident(
                type,
                severity,
                evidence.getFirst().sourceIp(),
                evidence.getFirst().timestamp(),
                evidence.getLast().timestamp(),
                usernames,
                evidence,
                description
        );
    }

    /**
     * Builds aggregated summaries for IP addresses
     * associated with detected security incidents.
     */
    public List<SuspiciousIpSummary> summarizeSuspiciousIps(
            List<SecurityEvent> events,
            List<SecurityIncident> incidents
    ) {

        Map<String, List<SecurityEvent>> eventsByIp =
                events.stream()
                        .collect(Collectors.groupingBy(
                                SecurityEvent::sourceIp
                        ));

        Map<String, List<SecurityIncident>> incidentsByIp =
                incidents.stream()
                        .collect(Collectors.groupingBy(
                                SecurityIncident::sourceIp
                        ));

        List<SuspiciousIpSummary> summaries = new ArrayList<>();

        for (var entry : incidentsByIp.entrySet()) {

            String ip = entry.getKey();

            List<SecurityIncident> ipIncidents = entry.getValue();

            List<SecurityEvent> ipEvents =
                    eventsByIp.getOrDefault(ip, List.of());

            long failedLogins = ipEvents.stream()
                    .filter(SecurityEvent::isFailedLogin)
                    .count();

            long successfulLogins = ipEvents.stream()
                    .filter(SecurityEvent::isSuccessfulLogin)
                    .count();

            Severity highestSeverity = ipIncidents.stream()
                    .map(SecurityIncident::severity)
                    .max(Comparator.naturalOrder())
                    .orElse(Severity.LOW);

            Set<String> targetedUsers = ipIncidents.stream()
                    .flatMap(incident ->
                            incident.targetedUsers().stream())
                    .collect(Collectors.toSet());

            summaries.add(new SuspiciousIpSummary(
                    ip,
                    ipEvents.size(),
                    failedLogins,
                    successfulLogins,
                    ipIncidents.size(),
                    highestSeverity,
                    targetedUsers
            ));
        }

        summaries.sort(
                Comparator.comparing(
                        SuspiciousIpSummary::highestSeverity
                ).reversed()
                        .thenComparing(
                                Comparator.comparingInt(
                                        SuspiciousIpSummary::incidentCount
                                ).reversed()
                        )
                        .thenComparing(
                                Comparator.comparingLong(
                                        SuspiciousIpSummary::failedLogins
                                ).reversed()
                        )
                        .thenComparing(
                                SuspiciousIpSummary::sourceIp
                        )
        );

        return List.copyOf(summaries);
    }

    private record AccountKey(
            String hostname,
            String username
    ) {
    }
}