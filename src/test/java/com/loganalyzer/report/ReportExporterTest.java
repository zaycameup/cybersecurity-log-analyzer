package com.loganalyzer.report;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import com.loganalyzer.analytics.SecurityAnalyticsService;
import com.loganalyzer.detection.ThreatDetectionEngine;
import com.loganalyzer.model.*;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ReportExporterTest {

    @TempDir
    Path tempDirectory;

    private ReportExporter exporter;

    private List<SecurityEvent> events;

    private List<SecurityIncident> incidents;

    private List<SuspiciousIpSummary> suspiciousIps;

    private SecurityAnalytics analytics;

    @BeforeEach
    void setUp() {

        exporter = new ReportExporter();

        events = new ArrayList<>();

        for (int i = 0; i < 5; i++) {

            events.add(new SecurityEvent(
                    Instant.parse("2026-11-30T10:00:00Z")
                            .plusSeconds(i * 10L),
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

        ThreatDetectionEngine engine =
                new ThreatDetectionEngine();

        incidents = engine.detect(events);

        suspiciousIps = engine.summarizeSuspiciousIps(
                events,
                incidents
        );

        analytics = new SecurityAnalyticsService()
                .analyze(events, incidents);
    }

    @Test
    void testExportAllCreatesSixFiles() throws Exception {

        List<Path> reports = exporter.exportAll(
                tempDirectory,
                analytics,
                events,
                incidents,
                suspiciousIps
        );

        assertEquals(6, reports.size());

        for (Path report : reports) {

            assertTrue(Files.exists(report));
            assertTrue(Files.size(report) > 0);
        }
    }

    @Test
    void testNestedReportDirectoryCreated() throws Exception {

        Path nested = tempDirectory.resolve("nested/reports");

        exporter.exportAll(
                nested,
                analytics,
                events,
                incidents,
                suspiciousIps
        );

        assertTrue(Files.isDirectory(nested));

        assertTrue(
                Files.exists(nested.resolve("security-summary.json"))
        );
    }

    @Test
    void testJsonContainsCorrectCounts() throws Exception {

        Path path = tempDirectory.resolve("summary.json");

        exporter.exportJson(path, analytics);

        JsonNode json =
                new ObjectMapper().readTree(path.toFile());

        assertEquals(5, json.get("totalEvents").asInt());
        assertEquals(5, json.get("failedLogins").asInt());
        assertEquals(1, json.get("totalIncidents").asInt());
        assertEquals(100.0, json.get("failureRate").asDouble());
    }

    @Test
    void testJsonUsesIsoTimestamps() throws Exception {

        Path path = tempDirectory.resolve("summary.json");

        exporter.exportJson(path, analytics);

        JsonNode json =
                new ObjectMapper().readTree(path.toFile());

        assertEquals(
                "2026-11-30T10:00:00Z",
                json.get("firstEvent").asText()
        );
    }

    @Test
    void testJsonSeverityDistribution() throws Exception {

        Path path = tempDirectory.resolve("summary.json");

        exporter.exportJson(path, analytics);

        JsonNode json =
                new ObjectMapper().readTree(path.toFile());

        assertEquals(
                1,
                json.get("severityDistribution")
                        .get("HIGH")
                        .asInt()
        );
    }

    @Test
    void testEventCsvHeader() throws Exception {

        Path path = tempDirectory.resolve("events.csv");

        exporter.exportEvents(path, events);

        String header = Files.readAllLines(path).getFirst();

        assertEquals(
                "timestamp,hostname,process_id,event_type,"
                        + "authentication_method,username,source_ip,"
                        + "source_port,invalid_user,raw_log",
                header
        );
    }

    @Test
    void testEventCsvRowCount() throws Exception {

        Path path = tempDirectory.resolve("events.csv");

        exporter.exportEvents(path, events);

        assertEquals(6, Files.readAllLines(path).size());
    }

    @Test
    void testIncidentCsvContent() throws Exception {

        Path path = tempDirectory.resolve("incidents.csv");

        exporter.exportIncidents(path, incidents);

        List<String> lines = Files.readAllLines(path);

        assertEquals(2, lines.size());

        assertTrue(
                lines.get(1).startsWith(
                        "BRUTE_FORCE,HIGH,203.0.113.42"
                )
        );
    }

    @Test
    void testSuspiciousIpCsvContent() throws Exception {

        Path path = tempDirectory.resolve("ips.csv");

        exporter.exportSuspiciousIps(path, suspiciousIps);

        List<String> lines = Files.readAllLines(path);

        assertEquals(2, lines.size());

        assertTrue(
                lines.get(1).startsWith(
                        "203.0.113.42,5,5,0,100.00,1,HIGH"
                )
        );
    }

    @Test
    void testAccountCsvContent() throws Exception {

        Path path = tempDirectory.resolve("accounts.csv");

        exporter.exportAccounts(
                path,
                analytics.accountActivity()
        );

        List<String> lines = Files.readAllLines(path);

        assertEquals(2, lines.size());

        assertEquals(
                "root,5,0,5,0,100.00",
                lines.get(1)
        );
    }

    @Test
    void testHourlyCsvContent() throws Exception {

        Path path = tempDirectory.resolve("hourly.csv");

        exporter.exportHourlyActivity(
                path,
                analytics.hourlyActivity()
        );

        List<String> lines = Files.readAllLines(path);

        assertEquals(2, lines.size());

        assertEquals(
                "2026-11-30T10:00:00Z,5,0,5",
                lines.get(1)
        );
    }

    @Test
    void testEmptyCsvContainsHeader() throws Exception {

        Path path = tempDirectory.resolve("empty.csv");

        exporter.exportEvents(path, List.of());

        assertEquals(1, Files.readAllLines(path).size());
    }

    @Test
    void testEmptyJsonAnalytics() throws Exception {

        SecurityAnalytics empty =
                new SecurityAnalyticsService()
                        .analyze(List.of(), List.of());

        Path path = tempDirectory.resolve("empty.json");

        exporter.exportJson(path, empty);

        JsonNode json =
                new ObjectMapper().readTree(path.toFile());

        assertEquals(0, json.get("totalEvents").asInt());

        assertTrue(json.get("firstEvent").isNull());

        assertTrue(json.get("ipActivity").isEmpty());
    }

    @Test
    void testExistingReportIsOverwritten() throws Exception {

        Path path = tempDirectory.resolve("events.csv");

        exporter.exportEvents(path, events);

        exporter.exportEvents(path, List.of());

        assertEquals(1, Files.readAllLines(path).size());
    }

    @Test
    void testCsvEscapesCommas() {

        assertEquals(
                "\"hello,world\"",
                CsvReportWriter.escape("hello,world")
        );
    }

    @Test
    void testCsvEscapesQuotes() {

        assertEquals(
                "\"hello\"\"world\"",
                CsvReportWriter.escape("hello\"world")
        );
    }

    @Test
    void testCsvEscapesLineBreaks() {

        assertEquals(
                "\"hello\nworld\"",
                CsvReportWriter.escape("hello\nworld")
        );
    }

    @Test
    void testCsvHandlesNullValues() {

        assertEquals(
                "",
                CsvReportWriter.escape(null)
        );
    }

    @Test
    void testCsvPreservesNormalText() {

        assertEquals(
                "server01",
                CsvReportWriter.escape("server01")
        );
    }

    @Test
    void testCsvFormulaProtection() {

        assertEquals(
                "'=1+1",
                CsvReportWriter.escape("=1+1")
        );

        assertEquals(
                "'+123",
                CsvReportWriter.escape("+123")
        );

        assertEquals(
                "'-123",
                CsvReportWriter.escape("-123")
        );

        assertEquals(
                "'@example",
                CsvReportWriter.escape("@example")
        );
    }

    @Test
    void testCsvFormulaProtectionWithLeadingWhitespace() {

        assertEquals(
                "'  =1+1",
                CsvReportWriter.escape("  =1+1")
        );
    }

    @Test
    void testCsvNumericValuesRemainNumeric() {

        assertEquals(
                "-123",
                CsvReportWriter.escape(-123)
        );
    }

    @Test
    void testCsvSupportsUnicode() throws Exception {

        Path path = tempDirectory.resolve("unicode.csv");

        try (CsvReportWriter writer = new CsvReportWriter(path)) {

            writer.writeRow("username");
            writer.writeRow("José");
        }

        assertEquals(
                "José",
                Files.readAllLines(path).get(1)
        );
    }

    @Test
    void testExportDoesNotModifyEvents() throws Exception {

        List<SecurityEvent> original = List.copyOf(events);

        exporter.exportAll(
                tempDirectory,
                analytics,
                events,
                incidents,
                suspiciousIps
        );

        assertEquals(original, events);
    }
}