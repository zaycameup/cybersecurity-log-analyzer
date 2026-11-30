package com.loganalyzer.cli;

import com.loganalyzer.Main;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class SecurityCommandTest {

    @TempDir
    Path tempDirectory;

    private record Result(
            int exitCode,
            String output,
            String error
    ) {}

    private Result execute(String... args) {

        StringWriter output = new StringWriter();
        StringWriter error = new StringWriter();

        int exitCode = Main.run(
                args,
                new PrintWriter(output),
                new PrintWriter(error)
        );

        return new Result(
                exitCode,
                output.toString(),
                error.toString()
        );
    }

    private String database() {
        return tempDirectory.resolve("test.db").toString();
    }

    private String sample() throws Exception {

        Path path = tempDirectory.resolve("auth.log");

        Files.writeString(path, """
                2026-11-30T10:00:01Z server01 sshd[1001]: Failed password for root from 203.0.113.42 port 52001 ssh2
                2026-11-30T10:00:02Z server01 sshd[1002]: Failed password for root from 203.0.113.42 port 52002 ssh2
                2026-11-30T10:00:03Z server01 sshd[1003]: Failed password for root from 203.0.113.42 port 52003 ssh2
                """);

        return path.toString();
    }

    @Test
    void testHelp() {

        Result result = execute("--help");

        assertEquals(0, result.exitCode());
        assertTrue(result.output().contains("analyze"));
        assertTrue(result.output().contains("dashboard"));
    }

    @Test
    void testNoArguments() {

        Result result = execute();

        assertEquals(0, result.exitCode());
        assertTrue(result.output().contains("Usage:"));
    }

    @Test
    void testVersion() {

        Result result = execute("--version");

        assertEquals(0, result.exitCode());
        assertTrue(result.output().contains("0.1.0"));
    }

    @Test
    void testAnalyzeHelp() {

        Result result = execute("analyze", "--help");

        assertEquals(0, result.exitCode());

        assertTrue(result.output()
                .contains("--brute-force-threshold"));
    }

    @Test
    void testMissingLogArgument() {

        assertEquals(2, execute("analyze").exitCode());
    }

    @Test
    void testUnknownOption() {

        assertEquals(2, execute("--unknown").exitCode());
    }

    @Test
    void testMissingLogFile() {

        Result result = execute(
                "analyze",
                tempDirectory.resolve("missing.log").toString(),
                "--db", database()
        );

        assertEquals(1, result.exitCode());
        assertFalse(result.error().isBlank());
    }

    @Test
    void testDefaultThresholds() throws Exception {

        Result result = execute(
                "analyze", sample(),
                "--db", database()
        );

        assertEquals(0, result.exitCode());
        assertTrue(result.output().contains("Total incidents: 0"));
    }

    @Test
    void testCustomBruteForceThreshold() throws Exception {

        Result result = execute(
                "analyze", sample(),
                "--db", database(),
                "--brute-force-threshold", "3"
        );

        assertEquals(0, result.exitCode());
        assertTrue(result.output().contains("Total incidents: 1"));
        assertTrue(result.output().contains("Severity: HIGH"));
    }

    @Test
    void testInvalidBruteForceThreshold() throws Exception {

        assertEquals(2, execute(
                "analyze", sample(),
                "--db", database(),
                "--brute-force-threshold", "1"
        ).exitCode());
    }

    @Test
    void testInvalidMultipleAccountThreshold() throws Exception {

        assertEquals(2, execute(
                "analyze", sample(),
                "--db", database(),
                "--multiple-account-threshold", "1"
        ).exitCode());
    }

    @Test
    void testInvalidSuccessThreshold() throws Exception {

        assertEquals(2, execute(
                "analyze", sample(),
                "--db", database(),
                "--success-after-failure-threshold", "0"
        ).exitCode());
    }

    @Test
    void testInvalidWindow() throws Exception {

        assertEquals(2, execute(
                "analyze", sample(),
                "--db", database(),
                "--window-minutes", "0"
        ).exitCode());
    }

    @Test
    void testNonNumericThreshold() throws Exception {

        assertEquals(2, execute(
                "analyze", sample(),
                "--db", database(),
                "--brute-force-threshold", "abc"
        ).exitCode());
    }

    @Test
    void testLegacyAnalyzeCommand() throws Exception {

        Result result = execute(
                sample(), "--db", database()
        );

        assertEquals(0, result.exitCode());
        assertTrue(result.output().contains("Parsed events: 3"));
    }

    @Test
    void testDatabaseStatistics() throws Exception {

        assertEquals(0, execute(
                "analyze", sample(), "--db", database()
        ).exitCode());

        Result result = execute("stats", "--db", database());

        assertEquals(0, result.exitCode());
        assertTrue(result.output().contains("Stored events: 3"));
    }

    @Test
    void testLegacyDatabaseStatistics() {

        Result result = execute("--db-stats", database());

        assertEquals(0, result.exitCode());
        assertTrue(result.output().contains("Stored events: 0"));
    }

    @Test
    void testHistoricalAnalytics() throws Exception {

        assertEquals(0, execute(
                "analyze", sample(), "--db", database()
        ).exitCode());

        Result result = execute(
                "analytics", "--db", database()
        );

        assertEquals(0, result.exitCode());
        assertTrue(result.output().contains("Failure rate: 100.00%"));
    }

    @Test
    void testLegacyAnalytics() {

        Result result = execute("--analytics", database());

        assertEquals(0, result.exitCode());
        assertTrue(result.output().contains("Total events: 0"));
    }

    @Test
    void testHistoricalDashboard() {

        Result result = execute(
                "dashboard",
                "--db", database(),
                "--no-color"
        );

        assertEquals(0, result.exitCode());

        assertTrue(result.output()
                .contains("Security Operations Dashboard"));

        assertFalse(result.output().contains("\u001B["));
    }

    @Test
    void testForcedColor() {

        Result result = execute(
                "dashboard",
                "--db", database(),
                "--color"
        );

        assertEquals(0, result.exitCode());
        assertTrue(result.output().contains("\u001B["));
    }

    @Test
    void testNoColorTakesPrecedence() {

        Result result = execute(
                "dashboard",
                "--db", database(),
                "--color",
                "--no-color"
        );

        assertEquals(0, result.exitCode());
        assertFalse(result.output().contains("\u001B["));
    }

    @Test
    void testAnalyzeWithDashboard() throws Exception {

        Result result = execute(
                "analyze", sample(),
                "--db", database(),
                "--dashboard",
                "--no-color"
        );

        assertEquals(0, result.exitCode());

        assertTrue(result.output()
                .contains("Current Input File Dashboard"));
    }

    @Test
    void testReportExport() throws Exception {

        Path reports = tempDirectory.resolve("reports");

        Result result = execute(
                "export",
                "--db", database(),
                "--output", reports.toString()
        );

        assertEquals(0, result.exitCode());

        try (var files = Files.list(reports)) {
            assertEquals(6, files.count());
        }
    }

    @Test
    void testLegacyExport() {

        Path reports = tempDirectory.resolve("legacy-reports");

        Result result = execute(
                "--export",
                reports.toString(),
                database()
        );

        assertEquals(0, result.exitCode());

        assertTrue(Files.exists(
                reports.resolve("security-summary.json")
        ));
    }

    @Test
    void testDuplicatePreventionThroughCli() throws Exception {

        String logFile = sample();

        assertEquals(0, execute(
                "analyze", logFile, "--db", database()
        ).exitCode());

        Result result = execute(
                "analyze", logFile, "--db", database()
        );

        assertEquals(0, result.exitCode());

        assertTrue(result.output()
                .contains("Duplicate events skipped: 3"));
    }
}