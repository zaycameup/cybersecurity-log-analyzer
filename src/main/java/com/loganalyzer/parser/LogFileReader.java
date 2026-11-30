package com.loganalyzer.parser;

import com.loganalyzer.model.LogReadResult;
import com.loganalyzer.model.SecurityEvent;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Reads authentication log files and collects parsed security events.
 */
public class LogFileReader {

    private final SshLogParser parser;

    public LogFileReader() {
        this(new SshLogParser());
    }

    public LogFileReader(SshLogParser parser) {
        this.parser = Objects.requireNonNull(parser);
    }

    public LogReadResult read(Path path) throws IOException {

        Objects.requireNonNull(path, "Log file path is required.");

        List<SecurityEvent> events = new ArrayList<>();

        long totalLines = 0;
        long skippedLines = 0;

        try (BufferedReader reader = Files.newBufferedReader(
                path,
                StandardCharsets.UTF_8
        )) {

            String line;

            while ((line = reader.readLine()) != null) {

                totalLines++;

                Optional<SecurityEvent> event = parser.parse(line);

                if (event.isPresent()) {
                    events.add(event.get());
                } else {
                    skippedLines++;
                }
            }
        }

        return new LogReadResult(
                events,
                totalLines,
                skippedLines
        );
    }
}