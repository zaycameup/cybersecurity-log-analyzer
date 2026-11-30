package com.loganalyzer.report;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;

import com.loganalyzer.model.*;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.TreeSet;

/**
 * Exports security analytics and supporting records.
 */
public class ReportExporter {

    private final ObjectMapper mapper;

    public ReportExporter() {

        mapper = new ObjectMapper();

        mapper.registerModule(new JavaTimeModule());

        mapper.enable(SerializationFeature.INDENT_OUTPUT);

        mapper.enable(
                SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS
        );

        mapper.disable(
                SerializationFeature.WRITE_DATES_AS_TIMESTAMPS
        );
    }

    public List<Path> exportAll(
            Path directory,
            SecurityAnalytics analytics,
            List<SecurityEvent> events,
            List<SecurityIncident> incidents,
            List<SuspiciousIpSummary> suspiciousIps
    ) throws IOException {

        Objects.requireNonNull(directory);
        Objects.requireNonNull(analytics);
        Objects.requireNonNull(events);
        Objects.requireNonNull(incidents);
        Objects.requireNonNull(suspiciousIps);

        Files.createDirectories(directory);

        Path summary = directory.resolve(
                "security-summary.json"
        );

        Path eventReport = directory.resolve(
                "security-events.csv"
        );

        Path incidentReport = directory.resolve(
                "security-incidents.csv"
        );

        Path ipReport = directory.resolve(
                "suspicious-ips.csv"
        );

        Path accountReport = directory.resolve(
                "account-activity.csv"
        );

        Path hourlyReport = directory.resolve(
                "hourly-activity.csv"
        );

        exportJson(summary, analytics);

        exportEvents(eventReport, events);

        exportIncidents(incidentReport, incidents);

        exportSuspiciousIps(ipReport, suspiciousIps);

        exportAccounts(
                accountReport,
                analytics.accountActivity()
        );

        exportHourlyActivity(
                hourlyReport,
                analytics.hourlyActivity()
        );

        return List.of(
                summary,
                eventReport,
                incidentReport,
                ipReport,
                accountReport,
                hourlyReport
        );
    }

    public void exportJson(
            Path path,
            SecurityAnalytics analytics
    ) throws IOException {

        createParentDirectory(path);

        mapper.writeValue(path.toFile(), analytics);
    }

    public void exportEvents(
            Path path,
            List<SecurityEvent> events
    ) throws IOException {

        try (CsvReportWriter csv = new CsvReportWriter(path)) {

            csv.writeRow(
                    "timestamp",
                    "hostname",
                    "process_id",
                    "event_type",
                    "authentication_method",
                    "username",
                    "source_ip",
                    "source_port",
                    "invalid_user",
                    "raw_log"
            );

            for (SecurityEvent event : events) {

                csv.writeRow(
                        event.timestamp(),
                        event.hostname(),
                        event.processId(),
                        event.eventType(),
                        event.authenticationMethod(),
                        event.username(),
                        event.sourceIp(),
                        event.sourcePort(),
                        event.invalidUser(),
                        event.rawLog()
                );
            }
        }
    }

    public void exportIncidents(
            Path path,
            List<SecurityIncident> incidents
    ) throws IOException {

        try (CsvReportWriter csv = new CsvReportWriter(path)) {

            csv.writeRow(
                    "incident_type",
                    "severity",
                    "source_ip",
                    "first_seen",
                    "last_seen",
                    "targeted_users",
                    "event_count",
                    "failed_attempts",
                    "successful_attempts",
                    "description"
            );

            for (SecurityIncident incident : incidents) {

                csv.writeRow(
                        incident.incidentType(),
                        incident.severity(),
                        incident.sourceIp(),
                        incident.firstSeen(),
                        incident.lastSeen(),
                        String.join(
                                ";",
                                new TreeSet<>(incident.targetedUsers())
                        ),
                        incident.eventCount(),
                        incident.failedAttempts(),
                        incident.successfulAttempts(),
                        incident.description()
                );
            }
        }
    }

    public void exportSuspiciousIps(
            Path path,
            List<SuspiciousIpSummary> summaries
    ) throws IOException {

        try (CsvReportWriter csv = new CsvReportWriter(path)) {

            csv.writeRow(
                    "source_ip",
                    "total_events",
                    "failed_logins",
                    "successful_logins",
                    "failure_rate",
                    "incident_count",
                    "highest_severity",
                    "targeted_users"
            );

            for (SuspiciousIpSummary summary : summaries) {

                csv.writeRow(
                        summary.sourceIp(),
                        summary.totalEvents(),
                        summary.failedLogins(),
                        summary.successfulLogins(),
                        formatPercentage(summary.failureRate()),
                        summary.incidentCount(),
                        summary.highestSeverity(),
                        String.join(
                                ";",
                                new TreeSet<>(summary.targetedUsers())
                        )
                );
            }
        }
    }

    public void exportAccounts(
            Path path,
            List<SecurityAnalytics.AccountActivity> accounts
    ) throws IOException {

        try (CsvReportWriter csv = new CsvReportWriter(path)) {

            csv.writeRow(
                    "username",
                    "total_events",
                    "successful_logins",
                    "failed_logins",
                    "invalid_user_attempts",
                    "failure_rate"
            );

            for (SecurityAnalytics.AccountActivity account : accounts) {

                csv.writeRow(
                        account.username(),
                        account.totalEvents(),
                        account.successfulLogins(),
                        account.failedLogins(),
                        account.invalidUserAttempts(),
                        formatPercentage(account.failureRate())
                );
            }
        }
    }

    public void exportHourlyActivity(
            Path path,
            List<SecurityAnalytics.HourlyActivity> activity
    ) throws IOException {

        try (CsvReportWriter csv = new CsvReportWriter(path)) {

            csv.writeRow(
                    "hour_utc",
                    "total_events",
                    "successful_logins",
                    "failed_logins"
            );

            for (SecurityAnalytics.HourlyActivity hour : activity) {

                csv.writeRow(
                        hour.hour(),
                        hour.totalEvents(),
                        hour.successfulLogins(),
                        hour.failedLogins()
                );
            }
        }
    }

    private String formatPercentage(double value) {

        return String.format(
                Locale.ROOT,
                "%.2f",
                value
        );
    }

    private void createParentDirectory(Path path)
            throws IOException {

        Path parent = path.toAbsolutePath().getParent();

        if (parent != null) {
            Files.createDirectories(parent);
        }
    }
}