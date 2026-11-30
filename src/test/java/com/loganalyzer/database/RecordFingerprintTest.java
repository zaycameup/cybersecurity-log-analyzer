package com.loganalyzer.database;

import com.loganalyzer.detection.ThreatDetectionEngine;
import com.loganalyzer.model.*;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class RecordFingerprintTest {

    private SecurityEvent event(long seconds, String username) {

        return new SecurityEvent(
                Instant.parse("2026-11-30T10:00:00Z")
                        .plusSeconds(seconds),
                "server01",
                1001,
                EventType.FAILED_LOGIN,
                "password",
                username,
                "203.0.113.42",
                52001,
                false,
                "Synthetic log entry"
        );
    }

    @Test
    void testDeterministicEventFingerprint() {

        assertEquals(
                RecordFingerprint.forEvent(event(0, "root")),
                RecordFingerprint.forEvent(event(0, "root"))
        );
    }

    @Test
    void testFingerprintLength() {

        assertEquals(
                64,
                RecordFingerprint.forEvent(
                        event(0, "root")
                ).length()
        );
    }

    @Test
    void testDifferentTimestampsProduceDifferentKeys() {

        assertNotEquals(
                RecordFingerprint.forEvent(event(0, "root")),
                RecordFingerprint.forEvent(event(1, "root"))
        );
    }

    @Test
    void testDifferentUsersProduceDifferentKeys() {

        assertNotEquals(
                RecordFingerprint.forEvent(event(0, "root")),
                RecordFingerprint.forEvent(event(0, "admin"))
        );
    }

    @Test
    void testIncidentFingerprintIsDeterministic() {

        List<SecurityEvent> events = new ArrayList<>();

        for (int i = 0; i < 5; i++) {
            events.add(event(i * 10L, "root"));
        }

        ThreatDetectionEngine engine =
                new ThreatDetectionEngine();

        SecurityIncident first =
                engine.detect(events).getFirst();

        Collections.reverse(events);

        SecurityIncident second =
                engine.detect(events).getFirst();

        assertEquals(
                RecordFingerprint.forIncident(first),
                RecordFingerprint.forIncident(second)
        );
    }

    @Test
    void testRawLogFormattingDoesNotChangeEventIdentity() {

        SecurityEvent original = event(0, "root");

        SecurityEvent reformatted = new SecurityEvent(
                original.timestamp(),
                original.hostname(),
                original.processId(),
                original.eventType(),
                original.authenticationMethod(),
                original.username(),
                original.sourceIp(),
                original.sourcePort(),
                original.invalidUser(),
                "  Different raw log formatting  "
        );

        assertEquals(
                RecordFingerprint.forEvent(original),
                RecordFingerprint.forEvent(reformatted)
        );
    }
}