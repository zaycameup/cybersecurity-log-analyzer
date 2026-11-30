package com.loganalyzer.cli;

import com.loganalyzer.analytics.SecurityAnalyticsService;
import com.loganalyzer.dashboard.DashboardRenderer;
import com.loganalyzer.database.DatabaseManager;
import com.loganalyzer.database.SecurityRepository;
import com.loganalyzer.detection.DetectionConfig;
import com.loganalyzer.detection.ThreatDetectionEngine;
import com.loganalyzer.model.*;
import com.loganalyzer.parser.LogFileReader;
import com.loganalyzer.report.ReportExporter;

import picocli.CommandLine;
import picocli.CommandLine.*;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Path;
import java.sql.SQLException;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.TreeSet;
import java.util.concurrent.Callable;

@Command(
        name = "cybersecurity-log-analyzer",
        description = "Authentication log analysis and threat detection.",
        version = "0.1.0",
        mixinStandardHelpOptions = true,
        subcommands = {
                SecurityCommand.Analyze.class,
                SecurityCommand.Dashboard.class,
                SecurityCommand.Stats.class,
                SecurityCommand.Analytics.class,
                SecurityCommand.Export.class
        }
)
public class SecurityCommand implements Runnable {

    @Spec
    private Model.CommandSpec spec;

    @Override
    public void run() {
        spec.commandLine().usage(spec.commandLine().getOut());
    }

    static class DatabaseOptions {

        @Option(
                names = "--db",
                description = "SQLite database path.",
                defaultValue = "data/security.db"
        )
        Path database;
    }

    static class DisplayOptions {

        @Option(
                names = "--color",
                description = "Force ANSI color output."
        )
        boolean color;

        @Option(
                names = "--no-color",
                description = "Disable ANSI color output."
        )
        boolean noColor;

        boolean useColor() {
            return !noColor && (
                    color || (
                            System.console() != null
                            && System.getenv("NO_COLOR") == null
                    )
            );
        }
    }

    private static SecurityRepository openRepository(Path path)
            throws IOException, SQLException {

        DatabaseManager manager = new DatabaseManager(path);

        manager.initialize();

        return new SecurityRepository(manager);
    }

    private static int error(
            Model.CommandSpec spec,
            Exception exception
    ) {

        spec.commandLine().getErr()
                .println("Error: " + exception.getMessage());

        return 1;
    }

    @Command(
            name = "analyze",
            description = "Analyze and store authentication logs.",
            mixinStandardHelpOptions = true
    )
    public static class Analyze implements Callable<Integer> {

        @Spec
        private Model.CommandSpec spec;

        @Mixin
        private DatabaseOptions databaseOptions;

        @Mixin
        private DisplayOptions displayOptions;

        @Parameters(
                index = "0",
                paramLabel = "<log-file>",
                description = "Authentication log file."
        )
        private Path logFile;

        @Option(
                names = "--brute-force-threshold",
                defaultValue = "5",
                description = "Failed attempts required for brute-force detection."
        )
        private int bruteForceThreshold;

        @Option(
                names = "--multiple-account-threshold",
                defaultValue = "3",
                description = "Distinct usernames required for detection."
        )
        private int multipleAccountThreshold;

        @Option(
                names = "--success-after-failure-threshold",
                defaultValue = "1",
                description = "Prior failures required for success correlation."
        )
        private int successAfterFailureThreshold;

        @Option(
                names = "--window-minutes",
                defaultValue = "5",
                description = "Detection window in minutes."
        )
        private long windowMinutes;

        @Option(
                names = "--dashboard",
                description = "Display the current analysis dashboard."
        )
        private boolean dashboard;

        @Override
        public Integer call() {

            DetectionConfig config;

            try {

                config = new DetectionConfig(
                        bruteForceThreshold,
                        multipleAccountThreshold,
                        successAfterFailureThreshold,
                        Duration.ofMinutes(windowMinutes)
                );

            } catch (IllegalArgumentException | ArithmeticException e) {

                spec.commandLine().getErr()
                        .println("Invalid detection configuration: "
                                + e.getMessage());

                return 2;
            }

            PrintWriter out = spec.commandLine().getOut();

            try {

                LogReadResult result =
                        new LogFileReader().read(logFile);

                ThreatDetectionEngine engine =
                        new ThreatDetectionEngine(config);

                List<SecurityIncident> incidents =
                        engine.detect(result.events());

                List<SuspiciousIpSummary> suspiciousIps =
                        engine.summarizeSuspiciousIps(
                                result.events(), incidents);

                SecurityRepository repository =
                        openRepository(databaseOptions.database);

                DatabaseSaveResult saved =
                        repository.saveAnalysis(
                                result.events(), incidents);

                out.println("Log Analysis Summary");
                out.println("-".repeat(48));

                out.println("Input file: " + logFile);
                out.println("Total lines: " + result.totalLines());
                out.println("Parsed events: " + result.parsedLines());
                out.println("Skipped lines: " + result.skippedLines());
                out.println("Successful logins: " + result.successfulLogins());
                out.println("Failed logins: " + result.failedLogins());
                out.println("Invalid user attempts: "
                        + result.invalidUserAttempts());

                out.println();
                out.println("Detection Configuration");
                out.println("-".repeat(48));

                out.println("Brute-force threshold: " + bruteForceThreshold);
                out.println("Multiple-account threshold: "
                        + multipleAccountThreshold);

                out.println("Success-after-failure threshold: "
                        + successAfterFailureThreshold);

                out.println("Detection window: "
                        + windowMinutes + " minutes");

                printIncidents(out, incidents);
                printSuspiciousIps(out, suspiciousIps);

                out.println();
                out.println("Database Storage Summary");
                out.println("-".repeat(48));

                out.println("Database: "
                        + databaseOptions.database.toAbsolutePath().normalize());

                out.println("New events: " + saved.insertedEvents());

                out.println("Duplicate events skipped: "
                        + saved.duplicateEvents());

                out.println("New incidents: " + saved.insertedIncidents());

                out.println("Duplicate incidents skipped: "
                        + saved.duplicateIncidents());

                out.println("New evidence links: "
                        + saved.insertedEvidenceLinks());

                printStatistics(out, repository.getStatistics());

                if (dashboard) {

                    SecurityAnalytics analytics =
                            new SecurityAnalyticsService()
                                    .analyze(result.events(), incidents);

                    out.println();
                    out.println("Current Input File Dashboard");

                    new DashboardRenderer(displayOptions.useColor())
                            .render(out, analytics, suspiciousIps);
                }

                out.println();
                out.println("Log analysis completed successfully.");

                return 0;

            } catch (IOException | SQLException e) {
                return error(spec, e);
            }
        }
    }

    @Command(
            name = "dashboard",
            description = "Display historical security dashboard.",
            mixinStandardHelpOptions = true
    )
    public static class Dashboard implements Callable<Integer> {

        @Spec
        private Model.CommandSpec spec;

        @Mixin
        private DatabaseOptions databaseOptions;

        @Mixin
        private DisplayOptions displayOptions;

        @Override
        public Integer call() {

            try {

                SecurityRepository repository =
                        openRepository(databaseOptions.database);

                List<SecurityEvent> events =
                        repository.findAllEvents();

                List<SecurityIncident> incidents =
                        repository.findAllIncidents();

                SecurityAnalytics analytics =
                        new SecurityAnalyticsService()
                                .analyze(events, incidents);

                List<SuspiciousIpSummary> suspiciousIps =
                        new ThreatDetectionEngine()
                                .summarizeSuspiciousIps(events, incidents);

                new DashboardRenderer(displayOptions.useColor())
                        .render(
                                spec.commandLine().getOut(),
                                analytics,
                                suspiciousIps
                        );

                return 0;

            } catch (IOException | SQLException e) {
                return error(spec, e);
            }
        }
    }

    @Command(
            name = "stats",
            description = "Display historical database statistics.",
            mixinStandardHelpOptions = true
    )
    public static class Stats implements Callable<Integer> {

        @Spec
        private Model.CommandSpec spec;

        @Mixin
        private DatabaseOptions databaseOptions;

        @Override
        public Integer call() {

            try {

                SecurityRepository repository =
                        openRepository(databaseOptions.database);

                printStatistics(
                        spec.commandLine().getOut(),
                        repository.getStatistics()
                );

                return 0;

            } catch (IOException | SQLException e) {
                return error(spec, e);
            }
        }
    }

    @Command(
            name = "analytics",
            description = "Display historical security analytics.",
            mixinStandardHelpOptions = true
    )
    public static class Analytics implements Callable<Integer> {

        @Spec
        private Model.CommandSpec spec;

        @Mixin
        private DatabaseOptions databaseOptions;

        @Override
        public Integer call() {

            try {

                SecurityRepository repository =
                        openRepository(databaseOptions.database);

                SecurityAnalytics analytics =
                        new SecurityAnalyticsService().analyze(
                                repository.findAllEvents(),
                                repository.findAllIncidents()
                        );

                printAnalytics(spec.commandLine().getOut(), analytics);

                return 0;

            } catch (IOException | SQLException e) {
                return error(spec, e);
            }
        }
    }

    @Command(
            name = "export",
            description = "Generate CSV and JSON security reports.",
            mixinStandardHelpOptions = true
    )
    public static class Export implements Callable<Integer> {

        @Spec
        private Model.CommandSpec spec;

        @Mixin
        private DatabaseOptions databaseOptions;

        @Option(
                names = {"-o", "--output"},
                defaultValue = "reports",
                description = "Report output directory."
        )
        private Path output;

        @Override
        public Integer call() {

            try {

                SecurityRepository repository =
                        openRepository(databaseOptions.database);

                List<SecurityEvent> events =
                        repository.findAllEvents();

                List<SecurityIncident> incidents =
                        repository.findAllIncidents();

                SecurityAnalytics analytics =
                        new SecurityAnalyticsService()
                                .analyze(events, incidents);

                List<SuspiciousIpSummary> suspiciousIps =
                        new ThreatDetectionEngine()
                                .summarizeSuspiciousIps(events, incidents);

                List<Path> reports =
                        new ReportExporter().exportAll(
                                output,
                                analytics,
                                events,
                                incidents,
                                suspiciousIps
                        );

                PrintWriter out = spec.commandLine().getOut();

                printAnalytics(out, analytics);

                out.println();
                out.println("Generated Reports");
                out.println("-".repeat(48));

                for (Path report : reports) {
                    out.println(report.toAbsolutePath().normalize());
                }

                out.println("Report export completed successfully.");

                return 0;

            } catch (IOException | SQLException e) {
                return error(spec, e);
            }
        }
    }

    private static void printIncidents(
            PrintWriter out,
            List<SecurityIncident> incidents
    ) {

        out.println();
        out.println("Threat Detection Summary");
        out.println("-".repeat(48));
        out.println("Total incidents: " + incidents.size());

        for (Severity severity : Severity.values()) {

            long count = incidents.stream()
                    .filter(i -> i.severity() == severity)
                    .count();

            out.println(severity + ": " + count);
        }

        if (incidents.isEmpty()) {
            out.println("No suspicious activity detected by configured rules.");
        }

        int number = 1;

        for (SecurityIncident incident : incidents) {

            out.println();
            out.println("Incident #" + number++);

            out.println("Type: "
                    + incident.incidentType().getDescription());

            out.println("Severity: " + incident.severity());
            out.println("Source IP: " + incident.sourceIp());
            out.println("First seen: " + incident.firstSeen());
            out.println("Last seen: " + incident.lastSeen());

            out.println("Targeted users: "
                    + new TreeSet<>(incident.targetedUsers()));

            out.println("Evidence events: " + incident.eventCount());
            out.println("Description: " + incident.description());
            out.println("-".repeat(48));
        }
    }

    private static void printSuspiciousIps(
            PrintWriter out,
            List<SuspiciousIpSummary> summaries
    ) {

        out.println();
        out.println("Suspicious IP Addresses");
        out.println("-".repeat(48));
        out.println("Total suspicious IPs: " + summaries.size());

        out.printf("%-16s %-10s %8s %8s %10s %10s%n",
                "IP Address", "Severity", "Failed",
                "Success", "Incidents", "Fail Rate");

        for (SuspiciousIpSummary ip : summaries) {

            out.printf(Locale.ROOT,
                    "%-16s %-10s %8d %8d %10d %9.1f%%%n",
                    ip.sourceIp(),
                    ip.highestSeverity(),
                    ip.failedLogins(),
                    ip.successfulLogins(),
                    ip.incidentCount(),
                    ip.failureRate());
        }
    }

    private static void printStatistics(
            PrintWriter out,
            DatabaseStatistics stats
    ) {

        out.println();
        out.println("Historical Database Statistics");
        out.println("-".repeat(48));

        out.println("Stored events: " + stats.totalEvents());
        out.println("Successful logins: " + stats.successfulLogins());
        out.println("Failed logins: " + stats.failedLogins());
        out.println("Invalid user attempts: " + stats.invalidUserAttempts());
        out.println("Unique source IPs: " + stats.uniqueSourceIps());
        out.println("Stored incidents: " + stats.totalIncidents());

        out.println("LOW: " + stats.lowIncidents());
        out.println("MEDIUM: " + stats.mediumIncidents());
        out.println("HIGH: " + stats.highIncidents());
        out.println("CRITICAL: " + stats.criticalIncidents());

        out.println("Evidence links: " + stats.totalEvidenceLinks());
    }

    private static void printAnalytics(
            PrintWriter out,
            SecurityAnalytics analytics
    ) {

        out.println("Historical Security Analytics");
        out.println("-".repeat(48));

        out.println("Generated at: " + analytics.generatedAt());
        out.println("First event: " + analytics.firstEvent());
        out.println("Last event: " + analytics.lastEvent());

        out.println("Total events: " + analytics.totalEvents());
        out.println("Successful logins: " + analytics.successfulLogins());
        out.println("Failed logins: " + analytics.failedLogins());
        out.println("Invalid user attempts: "
                + analytics.invalidUserAttempts());

        out.printf(Locale.ROOT, "Success rate: %.2f%%%n",
                analytics.successRate());

        out.printf(Locale.ROOT, "Failure rate: %.2f%%%n",
                analytics.failureRate());

        out.println("Unique source IPs: " + analytics.uniqueSourceIps());
        out.println("Unique usernames: " + analytics.uniqueUsernames());
        out.println("Suspicious IPs: " + analytics.suspiciousIpCount());

        out.printf(Locale.ROOT, "Suspicious IP rate: %.2f%%%n",
                analytics.suspiciousIpRate());

        out.println("Total incidents: " + analytics.totalIncidents());

        out.println();
        out.println("Severity Distribution");

        for (Severity severity : Severity.values()) {

            out.println(severity + ": "
                    + analytics.severityDistribution()
                    .getOrDefault(severity, 0L));
        }

        out.println();
        out.println("Incident Type Distribution");

        for (IncidentType type : IncidentType.values()) {

            out.println(type + ": "
                    + analytics.incidentDistribution()
                    .getOrDefault(type, 0L));
        }

        out.println();
        out.println("Top Source IPs");

        out.printf("%-16s %8s %8s %8s %10s%n",
                "IP Address", "Total", "Failed", "Success", "Incidents");

        for (var ip : analytics.ipActivity()
                .stream().limit(10).toList()) {

            out.printf("%-16s %8d %8d %8d %10d%n",
                    ip.sourceIp(),
                    ip.totalEvents(),
                    ip.failedLogins(),
                    ip.successfulLogins(),
                    ip.incidentCount());
        }

        out.println();
        out.println("Most Targeted Accounts");

        out.printf("%-20s %8s %8s %8s %10s%n",
                "Username", "Total", "Failed", "Success", "Fail Rate");

        for (var account : analytics.accountActivity()
                .stream().limit(10).toList()) {

            out.printf(Locale.ROOT,
                    "%-20s %8d %8d %8d %9.1f%%%n",
                    account.username(),
                    account.totalEvents(),
                    account.failedLogins(),
                    account.successfulLogins(),
                    account.failureRate());
        }

        out.println();
        out.println("Hourly Authentication Activity (UTC)");

        out.printf("%-25s %8s %8s %8s%n",
                "Hour", "Total", "Failed", "Success");

        for (var hour : analytics.hourlyActivity()) {

            out.printf("%-25s %8d %8d %8d%n",
                    hour.hour(),
                    hour.totalEvents(),
                    hour.failedLogins(),
                    hour.successfulLogins());
        }
    }
}