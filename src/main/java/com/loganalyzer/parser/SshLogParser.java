package com.loganalyzer.parser;

import com.loganalyzer.model.EventType;
import com.loganalyzer.model.SecurityEvent;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses OpenSSH authentication log entries into security events.
 */
public class SshLogParser {

    private static final Pattern LOG_PATTERN = Pattern.compile(
            "^(?<timestamp>\\S+)\\s+" +
            "(?<hostname>\\S+)\\s+" +
            "sshd\\[(?<pid>\\d+)\\]:\\s+" +
            "(?<result>Accepted|Failed)\\s+" +
            "(?<method>password|publickey)\\s+" +
            "for\\s+" +
            "(?<invalidUser>invalid user\\s+)?" +
            "(?<username>\\S+)\\s+" +
            "from\\s+" +
            "(?<ip>\\S+)\\s+" +
            "port\\s+" +
            "(?<port>\\d+)\\s+" +
            "ssh2(?:\\s*:\\s*.*)?$"
    );

    /**
     * Parses a single supported SSH authentication log entry.
     * Unsupported or malformed entries return an empty Optional.
     */
    public Optional<SecurityEvent> parse(String line) {

        if (line == null || line.isBlank()) {
            return Optional.empty();
        }

        Matcher matcher = LOG_PATTERN.matcher(line.strip());

        if (!matcher.matches()) {
            return Optional.empty();
        }

        try {
            Instant timestamp = Instant.parse(
                    matcher.group("timestamp")
            );

            int processId = Integer.parseInt(
                    matcher.group("pid")
            );

            int sourcePort = Integer.parseInt(
                    matcher.group("port")
            );

            String sourceIp = matcher.group("ip");

            if (!isValidIpv4(sourceIp)) {
                return Optional.empty();
            }

            EventType eventType =
                    matcher.group("result").equals("Accepted")
                            ? EventType.SUCCESSFUL_LOGIN
                            : EventType.FAILED_LOGIN;

            SecurityEvent event = new SecurityEvent(
                    timestamp,
                    matcher.group("hostname"),
                    processId,
                    eventType,
                    matcher.group("method"),
                    matcher.group("username"),
                    sourceIp,
                    sourcePort,
                    matcher.group("invalidUser") != null,
                    line
            );

            return Optional.of(event);

        } catch (DateTimeParseException | IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    /**
     * Validates an IPv4 address without performing DNS lookups.
     */
    private boolean isValidIpv4(String ip) {

        String[] octets = ip.split("\\.", -1);

        if (octets.length != 4) {
            return false;
        }

        for (String octet : octets) {

            if (!octet.matches("0|[1-9][0-9]{0,2}")) {
                return false;
            }

            int value = Integer.parseInt(octet);

            if (value > 255) {
                return false;
            }
        }

        return true;
    }
}