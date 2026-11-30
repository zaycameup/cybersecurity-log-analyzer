package com.loganalyzer.detection;

import com.loganalyzer.model.*;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ThreatDetectionEngineTest {

    private static final String IP = "203.0.113.42";

    private static final Instant BASE_TIME =
            Instant.parse("2026-11-30T10:00:00Z");

    private final ThreatDetectionEngine engine =
            new ThreatDetectionEngine();

    private SecurityEvent event(
            long seconds,
            String ip,
            String username,
            EventType type
    ) {

        return new SecurityEvent(
                BASE_TIME.plusSeconds(seconds),
                "server01",
                1001,
                type,
                "password",
                username,
                ip,
                52001,
                false,
                "Synthetic authentication event"
        );
    }

    private SecurityEvent failure(
            long seconds,
            String ip,
            String username
    ) {

        return event(
                seconds,
                ip,
                username,
                EventType.FAILED_LOGIN
        );
    }

    private SecurityEvent success(
            long seconds,
            String ip,
            String username
    ) {

        return event(
                seconds,
                ip,
                username,
                EventType.SUCCESSFUL_LOGIN
        );
    }

    private List<SecurityEvent> repeatedFailures(int count) {

        List<SecurityEvent> events = new ArrayList<>();

        for (int i = 0; i < count; i++) {

            events.add(failure(i * 10L, IP, "root"));
        }

        return events;
    }

    @Test
    void testEmptyEvents() {

        assertTrue(engine.detect(List.of()).isEmpty());
    }

    @Test
    void testSuccessfulLoginsOnly() {

        List<SecurityEvent> events = List.of(
                success(0, IP, "admin"),
                success(10, IP, "admin")
        );

        assertTrue(engine.detect(events).isEmpty());
    }

    @Test
    void testBruteForceDetection() {

        List<SecurityIncident> incidents =
                engine.detect(repeatedFailures(5));

        assertEquals(1, incidents.size());

        SecurityIncident incident = incidents.getFirst();

        assertEquals(
                IncidentType.BRUTE_FORCE,
                incident.incidentType()
        );

        assertEquals(Severity.HIGH, incident.severity());
        assertEquals(IP, incident.sourceIp());
        assertEquals(5, incident.failedAttempts());
    }

    @Test
    void testBelowBruteForceThreshold() {

        assertTrue(
                engine.detect(repeatedFailures(4)).isEmpty()
        );
    }

    @Test
    void testBruteForceOutsideWindow() {

        List<SecurityEvent> events = List.of(
                failure(0, IP, "root"),
                failure(301, IP, "root"),
                failure(602, IP, "root"),
                failure(903, IP, "root"),
                failure(1204, IP, "root")
        );

        assertTrue(engine.detect(events).isEmpty());
    }

    @Test
    void testExactWindowBoundary() {

        List<SecurityEvent> events = List.of(
                failure(0, IP, "root"),
                failure(60, IP, "root"),
                failure(120, IP, "root"),
                failure(180, IP, "root"),
                failure(300, IP, "root")
        );

        assertEquals(1, engine.detect(events).size());
    }

    @Test
    void testExpiredFailureExcluded() {

        List<SecurityEvent> events = List.of(
                failure(0, IP, "root"),
                failure(60, IP, "root"),
                failure(120, IP, "root"),
                failure(180, IP, "root"),
                failure(301, IP, "root")
        );

        assertTrue(engine.detect(events).isEmpty());
    }

    @Test
    void testDifferentIpsNotCombined() {

        List<SecurityEvent> events = List.of(
                failure(0, IP, "root"),
                failure(10, IP, "root"),
                failure(20, IP, "root"),
                failure(30, "192.0.2.10", "root"),
                failure(40, "192.0.2.10", "root")
        );

        assertTrue(engine.detect(events).isEmpty());
    }

    @Test
    void testMultipleAccountTargeting() {

        List<SecurityEvent> events = List.of(
                failure(0, IP, "admin"),
                failure(10, IP, "root"),
                failure(20, IP, "guest")
        );

        List<SecurityIncident> incidents =
                engine.detect(events);

        assertEquals(1, incidents.size());

        assertEquals(
                IncidentType.MULTIPLE_ACCOUNT_TARGETING,
                incidents.getFirst().incidentType()
        );

        assertEquals(
                3,
                incidents.getFirst().targetedUsers().size()
        );

        assertEquals(
                Severity.MEDIUM,
                incidents.getFirst().severity()
        );
    }

    @Test
    void testDuplicateUsernamesNotCountedAsDistinct() {

        List<SecurityEvent> events = List.of(
                failure(0, IP, "admin"),
                failure(10, IP, "admin"),
                failure(20, IP, "guest")
        );

        assertTrue(engine.detect(events).isEmpty());
    }

    @Test
    void testMultipleAccountTargetingOutsideWindow() {

        List<SecurityEvent> events = List.of(
                failure(0, IP, "admin"),
                failure(301, IP, "root"),
                failure(602, IP, "guest")
        );

        assertTrue(engine.detect(events).isEmpty());
    }

    @Test
    void testSuccessAfterFailure() {

        List<SecurityEvent> events = List.of(
                failure(0, IP, "admin"),
                success(10, IP, "admin")
        );

        List<SecurityIncident> incidents =
                engine.detect(events);

        assertEquals(1, incidents.size());

        SecurityIncident incident = incidents.getFirst();

        assertEquals(
                IncidentType.SUCCESS_AFTER_FAILURE,
                incident.incidentType()
        );

        assertEquals(Severity.MEDIUM, incident.severity());
        assertEquals(1, incident.failedAttempts());
        assertEquals(1, incident.successfulAttempts());
    }

    @Test
    void testCriticalSuccessAfterRepeatedFailures() {

        List<SecurityEvent> events = repeatedFailures(5);

        events.add(success(60, IP, "root"));

        List<SecurityIncident> incidents =
                engine.detect(events);

        assertEquals(2, incidents.size());

        assertEquals(
                Severity.CRITICAL,
                incidents.getFirst().severity()
        );

        assertEquals(
                IncidentType.SUCCESS_AFTER_FAILURE,
                incidents.getFirst().incidentType()
        );
    }

    @Test
    void testSuccessAfterFailureDifferentUser() {

        List<SecurityEvent> events = List.of(
                failure(0, IP, "admin"),
                success(10, IP, "guest")
        );

        assertTrue(engine.detect(events).isEmpty());
    }

    @Test
    void testSuccessAfterFailureDifferentIp() {

        List<SecurityEvent> events = List.of(
                failure(0, IP, "admin"),
                success(10, "192.0.2.10", "admin")
        );

        assertTrue(engine.detect(events).isEmpty());
    }

    @Test
    void testSuccessAfterFailureDifferentHostname() {

        SecurityEvent otherHostSuccess = new SecurityEvent(
                BASE_TIME.plusSeconds(10),
                "server02",
                1001,
                EventType.SUCCESSFUL_LOGIN,
                "password",
                "admin",
                IP,
                52001,
                false,
                "Synthetic authentication event"
        );

        List<SecurityEvent> events = List.of(
                failure(0, IP, "admin"),
                otherHostSuccess
        );

        assertTrue(engine.detect(events).isEmpty());
    }

    @Test
    void testSuccessAfterExpiredFailure() {

        List<SecurityEvent> events = List.of(
                failure(0, IP, "admin"),
                success(301, IP, "admin")
        );

        assertTrue(engine.detect(events).isEmpty());
    }

    @Test
    void testSuccessBeforeFailure() {

        List<SecurityEvent> events = List.of(
                success(0, IP, "admin"),
                failure(10, IP, "admin")
        );

        assertTrue(engine.detect(events).isEmpty());
    }

    @Test
    void testIdenticalTimestampsDoNotEstablishSequence() {

        List<SecurityEvent> events = List.of(
                failure(0, IP, "admin"),
                success(0, IP, "admin")
        );

        assertTrue(engine.detect(events).isEmpty());
    }

    @Test
    void testUnsortedEvents() {

        List<SecurityEvent> events = repeatedFailures(5);

        Collections.reverse(events);

        assertEquals(1, engine.detect(events).size());
    }

    @Test
    void testRepeatedSuccessDoesNotReuseFailures() {

        List<SecurityEvent> events = List.of(
                failure(0, IP, "admin"),
                success(10, IP, "admin"),
                success(20, IP, "admin")
        );

        assertEquals(1, engine.detect(events).size());
    }

    @Test
    void testSeparateBruteForceGroups() {

        assertEquals(
                2,
                engine.detect(repeatedFailures(10)).size()
        );
    }

    @Test
    void testConfigurableThresholds() {

        DetectionConfig config = new DetectionConfig(
                3,
                2,
                2,
                Duration.ofMinutes(1)
        );

        ThreatDetectionEngine customEngine =
                new ThreatDetectionEngine(config);

        assertEquals(
                1,
                customEngine.detect(repeatedFailures(3)).size()
        );

        assertTrue(customEngine.detect(List.of(
                failure(0, IP, "admin"),
                success(10, IP, "admin")
        )).isEmpty());
    }

    @Test
    void testInvalidBruteForceThreshold() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new DetectionConfig(
                        1, 3, 1, Duration.ofMinutes(5)
                )
        );
    }

    @Test
    void testInvalidMultipleAccountThreshold() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new DetectionConfig(
                        5, 1, 1, Duration.ofMinutes(5)
                )
        );
    }

    @Test
    void testInvalidSuccessThreshold() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new DetectionConfig(
                        5, 3, 0, Duration.ofMinutes(5)
                )
        );
    }

    @Test
    void testInvalidDetectionWindow() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new DetectionConfig(
                        5, 3, 1, Duration.ZERO
                )
        );
    }

    @Test
    void testSuspiciousIpSummary() {

        List<SecurityEvent> events = repeatedFailures(5);

        events.add(success(60, IP, "root"));

        List<SecurityIncident> incidents =
                engine.detect(events);

        List<SuspiciousIpSummary> summaries =
                engine.summarizeSuspiciousIps(events, incidents);

        assertEquals(1, summaries.size());

        SuspiciousIpSummary summary = summaries.getFirst();

        assertEquals(IP, summary.sourceIp());
        assertEquals(6, summary.totalEvents());
        assertEquals(5, summary.failedLogins());
        assertEquals(1, summary.successfulLogins());
        assertEquals(2, summary.incidentCount());
        assertEquals(Severity.CRITICAL, summary.highestSeverity());

        assertEquals(
                83.333,
                summary.failureRate(),
                0.001
        );
    }

    @Test
    void testNormalIpExcludedFromSuspiciousSummary() {

        List<SecurityEvent> events = repeatedFailures(5);

        events.add(success(60, "192.0.2.10", "admin"));

        List<SuspiciousIpSummary> summaries =
                engine.summarizeSuspiciousIps(
                        events,
                        engine.detect(events)
                );

        assertEquals(1, summaries.size());
        assertEquals(IP, summaries.getFirst().sourceIp());
    }

    @Test
    void testSeverityRanking() {

        List<SecurityEvent> events = repeatedFailures(5);

        events.add(failure(0, "198.51.100.17", "admin"));
        events.add(failure(10, "198.51.100.17", "guest"));
        events.add(failure(20, "198.51.100.17", "support"));

        List<SuspiciousIpSummary> summaries =
                engine.summarizeSuspiciousIps(
                        events,
                        engine.detect(events)
                );

        assertEquals(2, summaries.size());

        assertEquals(
                Severity.HIGH,
                summaries.get(0).highestSeverity()
        );

        assertEquals(
                Severity.MEDIUM,
                summaries.get(1).highestSeverity()
        );
    }

    @Test
    void testIncidentEvidenceImmutable() {

        SecurityIncident incident =
                engine.detect(repeatedFailures(5)).getFirst();

        assertThrows(
                UnsupportedOperationException.class,
                () -> incident.evidence().clear()
        );

        assertThrows(
                UnsupportedOperationException.class,
                () -> incident.targetedUsers().clear()
        );
    }

    @Test
    void testIncidentResultsImmutable() {

        List<SecurityIncident> incidents =
                engine.detect(repeatedFailures(5));

        assertThrows(
                UnsupportedOperationException.class,
                incidents::clear
        );
    }

    @Test
    void testOriginalEventOrderUnchanged() {

        List<SecurityEvent> events = repeatedFailures(5);

        Collections.reverse(events);

        List<SecurityEvent> original = List.copyOf(events);

        engine.detect(events);

        assertEquals(original, events);
    }
}