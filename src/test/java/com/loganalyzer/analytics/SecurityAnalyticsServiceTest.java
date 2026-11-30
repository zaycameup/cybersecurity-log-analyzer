package com.loganalyzer.analytics;

import com.loganalyzer.detection.ThreatDetectionEngine;
import com.loganalyzer.model.*;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class SecurityAnalyticsServiceTest {

    private static final Instant BASE_TIME =
            Instant.parse("2026-11-30T10:00:00Z");

    private static final String IP = "203.0.113.42";

    private final SecurityAnalyticsService service =
            new SecurityAnalyticsService(
                    Clock.fixed(BASE_TIME, ZoneOffset.UTC)
            );

    private SecurityEvent event(
            long seconds,
            String ip,
            String username,
            EventType type,
            boolean invalidUser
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
                invalidUser,
                "Synthetic authentication event"
        );
    }

    private List<SecurityEvent> sampleEvents() {

        List<SecurityEvent> events = new ArrayList<>();

        for (int i = 0; i < 5; i++) {

            events.add(event(
                    i * 10L,
                    IP,
                    "root",
                    EventType.FAILED_LOGIN,
                    false
            ));
        }

        events.add(event(
                60,
                "192.0.2.10",
                "admin",
                EventType.SUCCESSFUL_LOGIN,
                false
        ));

        events.add(event(
                70,
                "198.51.100.17",
                "guest",
                EventType.FAILED_LOGIN,
                true
        ));

        events.add(event(
                3600,
                "192.0.2.10",
                "admin",
                EventType.SUCCESSFUL_LOGIN,
                false
        ));

        return events;
    }

    private SecurityAnalytics analyzeSample() {

        List<SecurityEvent> events = sampleEvents();

        return service.analyze(
                events,
                new ThreatDetectionEngine().detect(events)
        );
    }

    @Test
    void testEmptyAnalytics() {

        SecurityAnalytics result =
                service.analyze(List.of(), List.of());

        assertEquals(0, result.totalEvents());
        assertEquals(0, result.totalIncidents());
        assertEquals(0.0, result.failureRate());
        assertEquals(0.0, result.successRate());
        assertEquals(0.0, result.suspiciousIpRate());
        assertNull(result.firstEvent());
        assertNull(result.lastEvent());
    }

    @Test
    void testAuthenticationCounts() {

        SecurityAnalytics result = analyzeSample();

        assertEquals(8, result.totalEvents());
        assertEquals(2, result.successfulLogins());
        assertEquals(6, result.failedLogins());
    }

    @Test
    void testAuthenticationRates() {

        SecurityAnalytics result = analyzeSample();

        assertEquals(25.0, result.successRate(), 0.001);
        assertEquals(75.0, result.failureRate(), 0.001);
    }

    @Test
    void testInvalidUserCount() {

        assertEquals(
                1,
                analyzeSample().invalidUserAttempts()
        );
    }

    @Test
    void testUniqueSourceIps() {

        assertEquals(
                3,
                analyzeSample().uniqueSourceIps()
        );
    }

    @Test
    void testUniqueUsernames() {

        assertEquals(
                3,
                analyzeSample().uniqueUsernames()
        );
    }

    @Test
    void testSuspiciousIpCount() {

        assertEquals(
                1,
                analyzeSample().suspiciousIpCount()
        );
    }

    @Test
    void testSuspiciousIpRate() {

        assertEquals(
                100.0 / 3.0,
                analyzeSample().suspiciousIpRate(),
                0.001
        );
    }

    @Test
    void testIncidentCount() {

        assertEquals(
                1,
                analyzeSample().totalIncidents()
        );
    }

    @Test
    void testSeverityDistribution() {

        var distribution =
                analyzeSample().severityDistribution();

        assertEquals(4, distribution.size());

        assertEquals(1L, distribution.get(Severity.HIGH).longValue());
        assertEquals(0L, distribution.get(Severity.LOW).longValue());
        assertEquals(0L, distribution.get(Severity.MEDIUM).longValue());
        assertEquals(0L, distribution.get(Severity.CRITICAL).longValue());
    }

    @Test
    void testIncidentDistribution() {

        var distribution =
                analyzeSample().incidentDistribution();

        assertEquals(
                1L,
                distribution.get(
                        IncidentType.BRUTE_FORCE
                ).longValue()
        );

        assertEquals(
                0L,
                distribution.get(
                        IncidentType.MULTIPLE_ACCOUNT_TARGETING
                ).longValue()
        );
    }

    @Test
    void testIpActivityRanking() {

        var activity = analyzeSample().ipActivity();

        assertEquals(3, activity.size());

        assertEquals(IP, activity.getFirst().sourceIp());

        assertEquals(5, activity.getFirst().totalEvents());
    }

    @Test
    void testIpActivityFailureRate() {

        var activity = analyzeSample().ipActivity();

        assertEquals(
                100.0,
                activity.getFirst().failureRate(),
                0.001
        );
    }

    @Test
    void testSuspiciousIpFlag() {

        var activity = analyzeSample().ipActivity();

        assertTrue(activity.getFirst().suspicious());

        assertEquals(
                1,
                activity.stream()
                        .filter(SecurityAnalytics.IpActivity::suspicious)
                        .count()
        );
    }

    @Test
    void testAccountRanking() {

        var accounts = analyzeSample().accountActivity();

        assertEquals("root", accounts.getFirst().username());
        assertEquals(5, accounts.getFirst().failedLogins());
    }

    @Test
    void testAccountInvalidUserActivity() {

        var guest = analyzeSample().accountActivity()
                .stream()
                .filter(account -> account.username().equals("guest"))
                .findFirst()
                .orElseThrow();

        assertEquals(1, guest.invalidUserAttempts());
        assertEquals(1, guest.failedLogins());
    }

    @Test
    void testHourlyActivityGrouping() {

        var hours = analyzeSample().hourlyActivity();

        assertEquals(2, hours.size());

        assertEquals(BASE_TIME, hours.get(0).hour());
        assertEquals(7, hours.get(0).totalEvents());

        assertEquals(
                BASE_TIME.plusSeconds(3600),
                hours.get(1).hour()
        );

        assertEquals(1, hours.get(1).totalEvents());
    }

    @Test
    void testHourlyAuthenticationCounts() {

        var hour = analyzeSample().hourlyActivity().getFirst();

        assertEquals(6, hour.failedLogins());
        assertEquals(1, hour.successfulLogins());
    }

    @Test
    void testTimestampRange() {

        SecurityAnalytics result = analyzeSample();

        assertEquals(BASE_TIME, result.firstEvent());

        assertEquals(
                BASE_TIME.plusSeconds(3600),
                result.lastEvent()
        );
    }

    @Test
    void testGeneratedTimestamp() {

        assertEquals(
                BASE_TIME,
                analyzeSample().generatedAt()
        );
    }

    @Test
    void testUnsortedInput() {

        List<SecurityEvent> events = sampleEvents();

        Collections.reverse(events);

        SecurityAnalytics result =
                service.analyze(events, List.of());

        assertEquals(BASE_TIME, result.firstEvent());

        assertEquals(
                BASE_TIME,
                result.hourlyActivity().getFirst().hour()
        );
    }

    @Test
    void testOriginalEventsRemainUnchanged() {

        List<SecurityEvent> events = sampleEvents();

        List<SecurityEvent> original = List.copyOf(events);

        service.analyze(events, List.of());

        assertEquals(original, events);
    }

    @Test
    void testAnalyticsCollectionsAreImmutable() {

        SecurityAnalytics result = analyzeSample();

        assertThrows(
                UnsupportedOperationException.class,
                () -> result.ipActivity().clear()
        );

        assertThrows(
                UnsupportedOperationException.class,
                () -> result.accountActivity().clear()
        );

        assertThrows(
                UnsupportedOperationException.class,
                () -> result.hourlyActivity().clear()
        );

        assertThrows(
                UnsupportedOperationException.class,
                () -> result.severityDistribution().clear()
        );
    }

    @Test
    void testSuccessfulLoginsOnly() {

        SecurityAnalytics result = service.analyze(
                List.of(event(
                        0,
                        IP,
                        "admin",
                        EventType.SUCCESSFUL_LOGIN,
                        false
                )),
                List.of()
        );

        assertEquals(100.0, result.successRate());
        assertEquals(0.0, result.failureRate());
    }

    @Test
    void testFailedLoginsOnly() {

        SecurityAnalytics result = service.analyze(
                List.of(event(
                        0,
                        IP,
                        "root",
                        EventType.FAILED_LOGIN,
                        false
                )),
                List.of()
        );

        assertEquals(0.0, result.successRate());
        assertEquals(100.0, result.failureRate());
    }
}