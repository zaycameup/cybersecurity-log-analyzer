package com.loganalyzer.dashboard;

import com.loganalyzer.analytics.SecurityAnalyticsService;
import com.loganalyzer.detection.ThreatDetectionEngine;
import com.loganalyzer.model.*;

import org.junit.jupiter.api.Test;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class DashboardRendererTest {

    private List<SecurityEvent> sampleEvents() {

        List<SecurityEvent> events = new ArrayList<>();

        for (int i = 0; i < 5; i++) {

            events.add(new SecurityEvent(
                    Instant.parse("2026-11-30T10:00:00Z")
                            .plusSeconds(i),
                    "server01",
                    1001,
                    EventType.FAILED_LOGIN,
                    "password",
                    "root",
                    "203.0.113.42",
                    52001,
                    false,
                    "Synthetic authentication event " + i
            ));
        }

        return events;
    }

    private String render(
            boolean color,
            List<SecurityEvent> events
    ) {

        ThreatDetectionEngine engine =
                new ThreatDetectionEngine();

        List<SecurityIncident> incidents =
                engine.detect(events);

        SecurityAnalytics analytics =
                new SecurityAnalyticsService()
                        .analyze(events, incidents);

        List<SuspiciousIpSummary> suspiciousIps =
                engine.summarizeSuspiciousIps(events, incidents);

        StringWriter output = new StringWriter();

        new DashboardRenderer(color).render(
                new PrintWriter(output),
                analytics,
                suspiciousIps
        );

        return output.toString();
    }

    @Test
    void testDashboardTitle() {

        assertTrue(render(false, sampleEvents())
                .contains("CYBERSECURITY LOG ANALYZER"));
    }

    @Test
    void testEventCount() {

        assertTrue(render(false, sampleEvents())
                .contains("Total events:       5"));
    }

    @Test
    void testFailureCount() {

        assertTrue(render(false, sampleEvents())
                .contains("Failed logins:      5"));
    }

    @Test
    void testIncidentCount() {

        assertTrue(render(false, sampleEvents())
                .contains("Total incidents:    1"));
    }

    @Test
    void testSuspiciousIpDisplayed() {

        assertTrue(render(false, sampleEvents())
                .contains("203.0.113.42"));
    }

    @Test
    void testSeverityDisplayed() {

        assertTrue(render(false, sampleEvents())
                .contains("HIGH"));
    }

    @Test
    void testTargetedAccountDisplayed() {

        assertTrue(render(false, sampleEvents())
                .contains("root"));
    }

    @Test
    void testFullFailureBar() {

        assertTrue(render(false, sampleEvents())
                .contains("#".repeat(30)));
    }

    @Test
    void testPercentageDisplayed() {

        assertTrue(render(false, sampleEvents())
                .contains("100.0%"));
    }

    @Test
    void testEmptyDashboard() {

        String output = render(false, List.of());

        assertTrue(output.contains("Total events:       0"));

        assertTrue(output.contains(
                "No suspicious IP addresses recorded."
        ));

        assertFalse(output.contains("NaN"));
        assertFalse(output.contains("Infinity"));
    }

    @Test
    void testPlainTextMode() {

        assertFalse(render(false, sampleEvents())
                .contains("\u001B["));
    }

    @Test
    void testColorMode() {

        assertTrue(render(true, sampleEvents())
                .contains("\u001B["));
    }

    @Test
    void testAnsiReset() {

        assertTrue(render(true, sampleEvents())
                .contains("\u001B[0m"));
    }

    @Test
    void testOriginalEventsUnchanged() {

        List<SecurityEvent> events = sampleEvents();

        List<SecurityEvent> original = List.copyOf(events);

        render(false, events);

        assertEquals(original, events);
    }
}