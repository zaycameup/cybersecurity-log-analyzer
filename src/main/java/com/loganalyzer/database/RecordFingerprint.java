package com.loganalyzer.database;

import com.loganalyzer.model.SecurityEvent;
import com.loganalyzer.model.SecurityIncident;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Generates deterministic SHA-256 identifiers for database records.
 */
public final class RecordFingerprint {

    private RecordFingerprint() {
    }

    public static String forEvent(SecurityEvent event) {

        return hash(
                event.timestamp().toString(),
                event.hostname(),
                Integer.toString(event.processId()),
                event.eventType().name(),
                event.authenticationMethod(),
                event.username(),
                event.sourceIp(),
                Integer.toString(event.sourcePort()),
                Boolean.toString(event.invalidUser())
        );
    }

    public static String forIncident(SecurityIncident incident) {

        String evidenceKeys = incident.evidence().stream()
                .map(RecordFingerprint::forEvent)
                .distinct()
                .sorted()
                .reduce((first, second) -> first + "," + second)
                .orElse("");

        return hash(
                incident.incidentType().name(),
                incident.severity().name(),
                incident.sourceIp(),
                incident.firstSeen().toString(),
                incident.lastSeen().toString(),
                evidenceKeys
        );
    }

    private static String hash(String... values) {

        try {

            MessageDigest digest =
                    MessageDigest.getInstance("SHA-256");

            for (String value : values) {

                byte[] bytes = value.getBytes(
                        StandardCharsets.UTF_8
                );

                digest.update(
                        ByteBuffer.allocate(Integer.BYTES)
                                .putInt(bytes.length)
                                .array()
                );

                digest.update(bytes);
            }

            return HexFormat.of().formatHex(digest.digest());

        } catch (NoSuchAlgorithmException e) {

            throw new IllegalStateException(
                    "SHA-256 is unavailable.",
                    e
            );
        }
    }
}