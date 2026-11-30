package com.loganalyzer;

import com.loganalyzer.analytics.SecurityAnalyticsService;
import com.loganalyzer.database.DatabaseManager;
import com.loganalyzer.database.SecurityRepository;
import com.loganalyzer.detection.ThreatDetectionEngine;
import com.loganalyzer.model.*;
import com.loganalyzer.parser.LogFileReader;
import com.loganalyzer.report.ReportExporter;

import java.io.IOException;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.List;
import java.util.Locale;
import java.util.TreeSet;

/**
 * Entry point for the Cybersecurity Log Analyzer.
 */
public class Main {

    public static final String VERSION = "0.1.0";

    private static final Path DEFAULT_DATABASE =
            Path.of("data", "security.db");

    private static final Path DEFAULT_REPORT_DIRECTORY =
            Path.of("reports");

    public static String getApplicationName() {
        return "Cybersecurity Log Analyzer";
    }

    public static String getVersion() {
        return VERSION;
    }

    public static void main(String[] args) {

        int exitCode = run(args);

        if (exitCode != 0) {
            System.exit(exitCode);
        }
    }

    public static int run(String[] args) {

        printHeader();

        if (args.length == 0
                || args[0].equals("--help")
                || args[0].equals("-h")) {

            printUsage();
            return 0;
        }

        try {

            if (args[0].equals("--db-stats")) {

                if (args.length > 2) {
                    printUsage();
                    return 2;
                }

                Path databasePath = args.length == 2
                        ? Path.of(args[1])
                        : DEFAULT_DATABASE;

                SecurityRepository repository =
                        openRepository(databasePath);

                printDatabaseStatistics(
                        repository.getStatistics()
                );

                return 0;
            }

            if (args[0].equals("--analytics")) {

                if (args.length > 2) {
                    printUsage();
                    return 2;
                }

                Path databasePath = args.length == 2
                        ? Path.of(args[1])
                        : DEFAULT_DATABASE;

                SecurityRepository repository =
                        openRepository(databasePath);

                SecurityAnalytics analytics =
                        new SecurityAnalyticsService().analyze(
                                repository.findAllEvents(),
                                repository.findAllIncidents()
                        );

                printAnalytics(analytics);

                return 0;
            }

            if (args[0].equals("--export")) {

                if (args.length > 3) {
                    printUsage();
                    return 2;
                }

                Path reportDirectory = args.length >= 2
                        ? Path.of(args[1])
                        : DEFAULT_REPORT_DIRECTORY;

                Path databasePath = args.length == 3
                        ? Path.of(args[2])
                        : DEFAULT_DATABASE;

                SecurityRepository repository =
                        openRepository(databasePath);

                List<SecurityEvent> events =
                        repository.findAllEvents();

                List<SecurityIncident> incidents =
                        repository.findAllIncidents();

                SecurityAnalytics analytics =
                        new SecurityAnalyticsService().analyze(
                                events,
                                incidents
                        );

                List<SuspiciousIpSummary> suspiciousIps =
                        new ThreatDetectionEngine()
                                .summarizeSuspiciousIps(
                                        events,
                                        incidents
                                );

                List<Path> reports =
                        new ReportExporter().exportAll(
                                reportDirectory,
                                analytics,
                                events,
                                incidents,
                                suspiciousIps
                        );

                printAnalytics(analytics);

                System.out.println();
                System.out.println("Generated Reports");
                System.out.println("----------------------------------------");

                for (Path report : reports) {

                    System.out.println(
                            report.toAbsolutePath().normalize()
                    );
                }

                System.out.println();
                System.out.println("Report export completed successfully.");

                return 0;
            }

            if (args.length != 1 && args.length != 3) {

                printUsage();
                return 2;
            }

            if (args.length == 3
                    && !args[1].equals("--db")) {

                printUsage();
                return 2;
            }

            if (args[0].startsWith("--")) {

                printUsage();
                return 2;
            }

            Path logPath = Path.of(args[0]);

            Path databasePath = args.length == 3
                    ? Path.of(args[2])
                    : DEFAULT_DATABASE;

            LogReadResult result =
                    new LogFileReader().read(logPath);

            ThreatDetectionEngine engine =
                    new ThreatDetectionEngine();

            List<SecurityIncident> incidents =
                    engine.detect(result.events());

            List<SuspiciousIpSummary> suspiciousIps =
                    engine.summarizeSuspiciousIps(
                            result.events(),
                            incidents
                    );

            SecurityRepository repository =
                    openRepository(databasePath);

            DatabaseSaveResult saveResult =
                    repository.saveAnalysis(
                            result.events(),
                            incidents
                    );

            printSummary(logPath, result);

            printIncidents(incidents);

            printSuspiciousIps(suspiciousIps);

            printDatabaseSaveResult(
                    databasePath.toAbsolutePath().normalize(),
                    saveResult
            );

            printDatabaseStatistics(
                    repository.getStatistics()
            );

            System.out.println();
            System.out.println("Log analysis completed successfully.");

            return 0;

        } catch (IOException | InvalidPathException e) {

            System.err.println(
                    "File error: " + e.getMessage()
            );

            return 1;

        } catch (SQLException e) {

            System.err.println(
                    "Database error: " + e.getMessage()
            );

            return 1;
        }
    }

    private static SecurityRepository openRepository(
            Path databasePath
    ) throws IOException, SQLException {

        DatabaseManager manager =
                new DatabaseManager(databasePath);

        manager.initialize();

        return new SecurityRepository(manager);
    }

    private static void printHeader() {

        System.out.println("========================================");
        System.out.println(getApplicationName());
        System.out.println("Version " + getVersion());
        System.out.println("========================================");
        System.out.println("Security Event Analysis & Threat Detection");
        System.out.println();
    }

    private static void printUsage() {

        System.out.println("Usage:");

        System.out.println(
                "java -jar cybersecurity-log-analyzer-0.1.0.jar "
                        + "<log-file> [--db <database-path>]"
        );

        System.out.println(
                "java -jar cybersecurity-log-analyzer-0.1.0.jar "
                        + "--db-stats [database-path]"
        );

        System.out.println(
                "java -jar cybersecurity-log-analyzer-0.1.0.jar "
                        + "--analytics [database-path]"
        );

        System.out.println(
                "java -jar cybersecurity-log-analyzer-0.1.0.jar "
                        + "--export [report-directory] [database-path]"
        );

        System.out.println();
        System.out.println("Default database: " + DEFAULT_DATABASE);
        System.out.println("Default reports: " + DEFAULT_REPORT_DIRECTORY);
    }

    private static void printSummary(
            Path logPath,
            LogReadResult result
    ) {

        System.out.println("Log Analysis Summary");
        System.out.println("----------------------------------------");

        System.out.println("Input file: " + logPath);
        System.out.println("Total lines: " + result.totalLines());
        System.out.println("Parsed events: " + result.parsedLines());
        System.out.println("Skipped lines: " + result.skippedLines());
        System.out.println("Successful logins: " + result.successfulLogins());
        System.out.println("Failed logins: " + result.failedLogins());
        System.out.println("Invalid user attempts: " + result.invalidUserAttempts());

        System.out.println("----------------------------------------");
    }

    private static void printIncidents(
            List<SecurityIncident> incidents
    ) {

        System.out.println();
        System.out.println("Threat Detection Summary");
        System.out.println("----------------------------------------");

        System.out.println("Total incidents: " + incidents.size());

        for (Severity severity : Severity.values()) {

            long count = incidents.stream()
                    .filter(incident ->
                            incident.severity() == severity)
                    .count();

            System.out.println(severity + ": " + count);
        }

        if (incidents.isEmpty()) {

            System.out.println(
                    "No suspicious activity detected by configured rules."
            );

            return;
        }

        System.out.println();
        System.out.println("Detected Security Incidents");
        System.out.println("----------------------------------------");

        int incidentNumber = 1;

        for (SecurityIncident incident : incidents) {

            System.out.println("Incident #" + incidentNumber++);

            System.out.println(
                    "Type: " + incident.incidentType().getDescription()
            );

            System.out.println("Severity: " + incident.severity());
            System.out.println("Source IP: " + incident.sourceIp());
            System.out.println("First seen: " + incident.firstSeen());
            System.out.println("Last seen: " + incident.lastSeen());

            System.out.println(
                    "Targeted users: "
                            + new TreeSet<>(incident.targetedUsers())
            );

            System.out.println(
                    "Evidence events: " + incident.eventCount()
            );

            System.out.println(
                    "Description: " + incident.description()
            );

            System.out.println("----------------------------------------");
        }
    }

    private static void printSuspiciousIps(
            List<SuspiciousIpSummary> summaries
    ) {

        System.out.println();
        System.out.println("Suspicious IP Addresses");
        System.out.println("----------------------------------------");

        System.out.println(
                "Total suspicious IPs: " + summaries.size()
        );

        if (summaries.isEmpty()) {
            return;
        }

        System.out.println();

        System.out.printf(
                "%-16s %-10s %8s %8s %10s %10s%n",
                "IP Address",
                "Severity",
                "Failed",
                "Success",
                "Incidents",
                "Fail Rate"
        );

        for (SuspiciousIpSummary summary : summaries) {

            System.out.printf(
                    Locale.ROOT,
                    "%-16s %-10s %8d %8d %10d %9.1f%%%n",
                    summary.sourceIp(),
                    summary.highestSeverity(),
                    summary.failedLogins(),
                    summary.successfulLogins(),
                    summary.incidentCount(),
                    summary.failureRate()
            );
        }

        System.out.println("----------------------------------------");
    }

    private static void printDatabaseSaveResult(
            Path databasePath,
            DatabaseSaveResult result
    ) {

        System.out.println();
        System.out.println("Database Storage Summary");
        System.out.println("----------------------------------------");

        System.out.println("Database: " + databasePath);

        System.out.println("New events: " + result.insertedEvents());

        System.out.println(
                "Duplicate events skipped: " + result.duplicateEvents()
        );

        System.out.println(
                "New incidents: " + result.insertedIncidents()
        );

        System.out.println(
                "Duplicate incidents skipped: "
                        + result.duplicateIncidents()
        );

        System.out.println(
                "New evidence links: " + result.insertedEvidenceLinks()
        );

        System.out.println("----------------------------------------");
    }

    private static void printDatabaseStatistics(
            DatabaseStatistics statistics
    ) {

        System.out.println();
        System.out.println("Historical Database Statistics");
        System.out.println("----------------------------------------");

        System.out.println("Stored events: " + statistics.totalEvents());
        System.out.println("Successful logins: " + statistics.successfulLogins());
        System.out.println("Failed logins: " + statistics.failedLogins());
        System.out.println("Invalid user attempts: " + statistics.invalidUserAttempts());
        System.out.println("Unique source IPs: " + statistics.uniqueSourceIps());
        System.out.println("Stored incidents: " + statistics.totalIncidents());

        System.out.println("LOW: " + statistics.lowIncidents());
        System.out.println("MEDIUM: " + statistics.mediumIncidents());
        System.out.println("HIGH: " + statistics.highIncidents());
        System.out.println("CRITICAL: " + statistics.criticalIncidents());

        System.out.println(
                "Evidence links: " + statistics.totalEvidenceLinks()
        );

        System.out.println("----------------------------------------");
    }

    private static void printAnalytics(SecurityAnalytics analytics) {

        System.out.println("Historical Security Analytics");
        System.out.println("----------------------------------------");

        System.out.println("Generated at: " + analytics.generatedAt());
        System.out.println("First event: " + analytics.firstEvent());
        System.out.println("Last event: " + analytics.lastEvent());

        System.out.println("Total events: " + analytics.totalEvents());
        System.out.println("Successful logins: " + analytics.successfulLogins());
        System.out.println("Failed logins: " + analytics.failedLogins());
        System.out.println("Invalid user attempts: " + analytics.invalidUserAttempts());

        System.out.printf(
                Locale.ROOT,
                "Success rate: %.2f%%%n",
                analytics.successRate()
        );

        System.out.printf(
                Locale.ROOT,
                "Failure rate: %.2f%%%n",
                analytics.failureRate()
        );

        System.out.println(
                "Unique source IPs: " + analytics.uniqueSourceIps()
        );

        System.out.println(
                "Unique usernames: " + analytics.uniqueUsernames()
        );

        System.out.println(
                "Suspicious IPs: " + analytics.suspiciousIpCount()
        );

        System.out.printf(
                Locale.ROOT,
                "Suspicious IP rate: %.2f%%%n",
                analytics.suspiciousIpRate()
        );

        System.out.println(
                "Total incidents: " + analytics.totalIncidents()
        );

        System.out.println();
        System.out.println("Severity Distribution");
        System.out.println("----------------------------------------");

        for (Severity severity : Severity.values()) {

            System.out.println(
                    severity + ": "
                            + analytics.severityDistribution()
                            .getOrDefault(severity, 0L)
            );
        }

        System.out.println();
        System.out.println("Incident Type Distribution");
        System.out.println("----------------------------------------");

        for (IncidentType type : IncidentType.values()) {

            System.out.println(
                    type + ": "
                            + analytics.incidentDistribution()
                            .getOrDefault(type, 0L)
            );
        }

        System.out.println();
        System.out.println("Top Source IPs");
        System.out.println("----------------------------------------");

        System.out.printf(
                "%-16s %8s %8s %8s %10s%n",
                "IP Address",
                "Total",
                "Failed",
                "Success",
                "Incidents"
        );

        for (var ip : analytics.ipActivity().stream().limit(10).toList()) {

            System.out.printf(
                    "%-16s %8d %8d %8d %10d%n",
                    ip.sourceIp(),
                    ip.totalEvents(),
                    ip.failedLogins(),
                    ip.successfulLogins(),
                    ip.incidentCount()
            );
        }

        System.out.println();
        System.out.println("Most Targeted Accounts");
        System.out.println("----------------------------------------");

        System.out.printf(
                "%-20s %8s %8s %8s %10s%n",
                "Username",
                "Total",
                "Failed",
                "Success",
                "Fail Rate"
        );

        for (var account :
                analytics.accountActivity().stream().limit(10).toList()) {

            System.out.printf(
                    Locale.ROOT,
                    "%-20s %8d %8d %8d %9.1f%%%n",
                    account.username(),
                    account.totalEvents(),
                    account.failedLogins(),
                    account.successfulLogins(),
                    account.failureRate()
            );
        }

        System.out.println();
        System.out.println("Hourly Authentication Activity (UTC)");
        System.out.println("----------------------------------------");

        System.out.printf(
                "%-25s %8s %8s %8s%n",
                "Hour",
                "Total",
                "Failed",
                "Success"
        );

        for (var hour : analytics.hourlyActivity()) {

            System.out.printf(
                    "%-25s %8d %8d %8d%n",
                    hour.hour(),
                    hour.totalEvents(),
                    hour.failedLogins(),
                    hour.successfulLogins()
            );
        }

        System.out.println("----------------------------------------");
    }
}