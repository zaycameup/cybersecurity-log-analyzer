package com.loganalyzer.parser;

import com.loganalyzer.model.EventType;
import com.loganalyzer.model.SecurityEvent;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;

class SshLogParserTest {

    private final SshLogParser parser = new SshLogParser();

    private static final String SUCCESS_LOG =
            "2026-11-30T10:00:01Z server01 sshd[1001]: " +
            "Accepted password for admin from 192.0.2.10 port 52001 ssh2";

    private static final String FAILED_LOG =
            "2026-11-30T10:01:12Z server01 sshd[1002]: " +
            "Failed password for root from 203.0.113.42 port 52002 ssh2";

    @Test
    void testSuccessfulLogin() {

        SecurityEvent event = parser.parse(SUCCESS_LOG).orElseThrow();

        assertEquals(
                EventType.SUCCESSFUL_LOGIN,
                event.eventType()
        );

        assertTrue(event.isSuccessfulLogin());
        assertFalse(event.isFailedLogin());
        assertEquals("admin", event.username());
        assertEquals("192.0.2.10", event.sourceIp());
        assertEquals("password", event.authenticationMethod());
        assertFalse(event.invalidUser());
    }

    @Test
    void testFailedLogin() {

        SecurityEvent event = parser.parse(FAILED_LOG).orElseThrow();

        assertEquals(EventType.FAILED_LOGIN, event.eventType());
        assertTrue(event.isFailedLogin());
        assertFalse(event.isSuccessfulLogin());
        assertEquals("root", event.username());
        assertEquals("203.0.113.42", event.sourceIp());
    }

    @Test
    void testTimestampExtraction() {

        SecurityEvent event = parser.parse(SUCCESS_LOG).orElseThrow();

        assertEquals(
                Instant.parse("2026-11-30T10:00:01Z"),
                event.timestamp()
        );
    }

    @Test
    void testHostnameExtraction() {

        SecurityEvent event = parser.parse(SUCCESS_LOG).orElseThrow();

        assertEquals("server01", event.hostname());
    }

    @Test
    void testProcessIdExtraction() {

        SecurityEvent event = parser.parse(SUCCESS_LOG).orElseThrow();

        assertEquals(1001, event.processId());
    }

    @Test
    void testPortExtraction() {

        SecurityEvent event = parser.parse(SUCCESS_LOG).orElseThrow();

        assertEquals(52001, event.sourcePort());
    }

    @Test
    void testRawLogPreserved() {

        SecurityEvent event = parser.parse(SUCCESS_LOG).orElseThrow();

        assertEquals(SUCCESS_LOG, event.rawLog());
    }

    @Test
    void testInvalidUser() {

        String line =
                "2026-11-30T10:02:01Z server01 sshd[1007]: " +
                "Failed password for invalid user guest " +
                "from 198.51.100.17 port 52007 ssh2";

        SecurityEvent event = parser.parse(line).orElseThrow();

        assertTrue(event.invalidUser());
        assertTrue(event.isFailedLogin());
        assertEquals("guest", event.username());
    }

    @Test
    void testPublicKeyAuthentication() {

        String line = SUCCESS_LOG.replace("password", "publickey");

        SecurityEvent event = parser.parse(line).orElseThrow();

        assertEquals("publickey", event.authenticationMethod());
        assertTrue(event.isSuccessfulLogin());
    }

    @Test
    void testPublicKeyWithFingerprint() {

        String line = SUCCESS_LOG.replace("password", "publickey")
                + ": ED25519 SHA256:exampleFingerprint";

        assertTrue(parser.parse(line).isPresent());
    }

    @Test
    void testNullInput() {
        assertTrue(parser.parse(null).isEmpty());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "",
            " ",
            "invalid log entry",
            "Connection closed",
            "Unsupported security event"
    })
    void testUnsupportedInput(String line) {
        assertTrue(parser.parse(line).isEmpty());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "999.0.2.10",
            "192.0.2",
            "192.0.2.10.1",
            "192.0.2.-1",
            "192.0.2.abc",
            "192.00.2.10",
            "example.com",
            "2001:db8::1"
    })
    void testInvalidOrUnsupportedIpAddress(String ip) {

        String line = SUCCESS_LOG.replace("192.0.2.10", ip);

        assertTrue(parser.parse(line).isEmpty());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "0",
            "65536",
            "-1",
            "999999999999999999"
    })
    void testInvalidPort(String port) {

        String line = SUCCESS_LOG.replace("52001", port);

        assertTrue(parser.parse(line).isEmpty());
    }

    @Test
    void testInvalidTimestamp() {

        String line = SUCCESS_LOG.replace(
                "2026-11-30T10:00:01Z",
                "invalid-timestamp"
        );

        assertTrue(parser.parse(line).isEmpty());
    }

    @Test
    void testInvalidProcessId() {

        String line = SUCCESS_LOG.replace("[1001]", "[0]");

        assertTrue(parser.parse(line).isEmpty());
    }

    @Test
    void testSuccessfulInvalidUserRejected() {

        String line = SUCCESS_LOG.replace(
                "for admin",
                "for invalid user admin"
        );

        assertTrue(parser.parse(line).isEmpty());
    }

    @Test
    void testUnsupportedAuthenticationMethod() {

        String line = SUCCESS_LOG.replace(
                "password",
                "unsupported"
        );

        assertTrue(parser.parse(line).isEmpty());
    }

    @Test
    void testSurroundingWhitespace() {

        assertTrue(
                parser.parse("  " + SUCCESS_LOG + "  ").isPresent()
        );
    }
}