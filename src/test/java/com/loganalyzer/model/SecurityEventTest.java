package com.loganalyzer.model;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;

class SecurityEventTest {

    private SecurityEvent createEvent(
            int processId,
            int port,
            String username,
            EventType eventType,
            boolean invalidUser
    ) {
        return new SecurityEvent(
                Instant.parse("2026-11-30T10:00:01Z"),
                "server01",
                processId,
                eventType,
                "password",
                username,
                "192.0.2.10",
                port,
                invalidUser,
                "Synthetic log entry"
        );
    }

    @Test
    void testValidEvent() {
        SecurityEvent event = createEvent(
                1001,
                52001,
                "admin",
                EventType.SUCCESSFUL_LOGIN,
                false
        );

        assertTrue(event.isSuccessfulLogin());
        assertEquals("admin", event.username());
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1})
    void testInvalidProcessId(int processId) {
        assertThrows(
                IllegalArgumentException.class,
                () -> createEvent(
                        processId,
                        52001,
                        "admin",
                        EventType.SUCCESSFUL_LOGIN,
                        false
                )
        );
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1, 65536})
    void testInvalidPort(int port) {
        assertThrows(
                IllegalArgumentException.class,
                () -> createEvent(
                        1001,
                        port,
                        "admin",
                        EventType.SUCCESSFUL_LOGIN,
                        false
                )
        );
    }

    @Test
    void testEmptyUsername() {
        assertThrows(
                IllegalArgumentException.class,
                () -> createEvent(
                        1001,
                        52001,
                        "",
                        EventType.SUCCESSFUL_LOGIN,
                        false
                )
        );
    }

    @Test
    void testSuccessfulInvalidUser() {
        assertThrows(
                IllegalArgumentException.class,
                () -> createEvent(
                        1001,
                        52001,
                        "admin",
                        EventType.SUCCESSFUL_LOGIN,
                        true
                )
        );
    }
}