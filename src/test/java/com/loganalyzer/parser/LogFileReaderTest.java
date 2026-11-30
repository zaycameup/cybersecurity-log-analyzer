package com.loganalyzer.parser;

import com.loganalyzer.model.LogReadResult;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class LogFileReaderTest {

    @TempDir
    Path tempDirectory;

    private final LogFileReader reader = new LogFileReader();

    private static final String SUCCESS_LOG =
            "2026-11-30T10:00:01Z server01 sshd[1001]: " +
            "Accepted password for admin from 192.0.2.10 port 52001 ssh2";

    private static final String FAILED_LOG =
            "2026-11-30T10:01:12Z server01 sshd[1002]: " +
            "Failed password for root from 203.0.113.42 port 52002 ssh2";

    private static final String INVALID_USER_LOG =
            "2026-11-30T10:02:01Z server01 sshd[1007]: " +
            "Failed password for invalid user guest " +
            "from 198.51.100.17 port 52007 ssh2";

    @Test
    void testReadValidLogFile() throws IOException {

        Path file = tempDirectory.resolve("auth.log");

        Files.write(file, List.of(SUCCESS_LOG, FAILED_LOG));

        LogReadResult result = reader.read(file);

        assertEquals(2, result.totalLines());
        assertEquals(2, result.parsedLines());
        assertEquals(0, result.skippedLines());
        assertEquals(1, result.successfulLogins());
        assertEquals(1, result.failedLogins());
    }

    @Test
    void testReadMixedLogFile() throws IOException {

        Path file = tempDirectory.resolve("mixed.log");

        Files.write(file, List.of(
                SUCCESS_LOG,
                "Malformed log entry",
                FAILED_LOG,
                "",
                INVALID_USER_LOG
        ));

        LogReadResult result = reader.read(file);

        assertEquals(5, result.totalLines());
        assertEquals(3, result.parsedLines());
        assertEquals(2, result.skippedLines());
        assertEquals(1, result.successfulLogins());
        assertEquals(2, result.failedLogins());
        assertEquals(1, result.invalidUserAttempts());
    }

    @Test
    void testEmptyLogFile() throws IOException {

        Path file = tempDirectory.resolve("empty.log");

        Files.createFile(file);

        LogReadResult result = reader.read(file);

        assertEquals(0, result.totalLines());
        assertEquals(0, result.parsedLines());
        assertEquals(0, result.skippedLines());
        assertTrue(result.events().isEmpty());
    }

    @Test
    void testUnsupportedEntriesOnly() throws IOException {

        Path file = tempDirectory.resolve("unsupported.log");

        Files.write(file, List.of(
                "Unsupported entry",
                "Malformed entry"
        ));

        LogReadResult result = reader.read(file);

        assertEquals(2, result.totalLines());
        assertEquals(0, result.parsedLines());
        assertEquals(2, result.skippedLines());
    }

    @Test
    void testMissingLogFile() {

        Path file = tempDirectory.resolve("missing.log");

        assertThrows(
                IOException.class,
                () -> reader.read(file)
        );
    }

    @Test
    void testEventsAreImmutable() throws IOException {

        Path file = tempDirectory.resolve("auth.log");

        Files.write(file, List.of(SUCCESS_LOG));

        LogReadResult result = reader.read(file);

        assertThrows(
                UnsupportedOperationException.class,
                () -> result.events().clear()
        );
    }

    @Test
    void testEventOrderPreserved() throws IOException {

        Path file = tempDirectory.resolve("auth.log");

        Files.write(file, List.of(SUCCESS_LOG, FAILED_LOG));

        LogReadResult result = reader.read(file);

        assertEquals("admin", result.events().get(0).username());
        assertEquals("root", result.events().get(1).username());
    }
}