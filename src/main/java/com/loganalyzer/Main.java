package com.loganalyzer;

import com.loganalyzer.detection.ThreatDetectionEngine;
import com.loganalyzer.model.LogReadResult;
import com.loganalyzer.model.SecurityIncident;
import com.loganalyzer.model.Severity;
import com.loganalyzer.model.SuspiciousIpSummary;
import com.loganalyzer.parser.LogFileReader;

import java.io.IOException;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.TreeSet;

/**
 * Entry point for the Cybersecurity Log Analyzer application.
 */
public class Main {

    public static final String VERSION = "0.1.0";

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

        if (args.length == 0) {
            printUsage();
            return 0;
        }

        if (args.length != 1) {

            System.err.println("Error: Expected one log file path.");

            printUsage();

            return 2;
        }

        if (args[0].equals("--help") || args[0].equals("-h")) {

            printUsage();

            return 0;
        }

        try {

            Path logPath = Path.of(args[0]);

            LogFileReader reader = new LogFileReader();

            LogReadResult result = reader.read(logPath);

            ThreatDetectionEngine engine =
                    new ThreatDetectionEngine();

            List<SecurityIncident> incidents =
                    engine.detect(result.events());

            List<SuspiciousIpSummary> suspiciousIps =
                    engine.summarizeSuspiciousIps(
                            result.events(),
                            incidents
                    );

            printSummary(logPath, result);

            printIncidents(incidents);

            printSuspiciousIps(suspiciousIps);

            System.out.println();
            System.out.println(
                    "Log analysis completed successfully."
            );

            return 0;

        } catch (IOException | InvalidPathException e) {

            System.err.println(
                    "Error reading log file: " + e.getMessage()
            );

            return 1;
        }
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
                "java -jar cybersecurity-log-analyzer-0.1.0.jar <log-file>"
        );

        System.out.println();
        System.out.println("Example:");

        System.out.println(
                "java -jar target/cybersecurity-log-analyzer-0.1.0.jar samples/auth.log"
        );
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

            System.out.println(
                    "Incident #" + incidentNumber++
            );

            System.out.println(
                    "Type: " + incident.incidentType().getDescription()
            );

            System.out.println(
                    "Severity: " + incident.severity()
            );

            System.out.println(
                    "Source IP: " + incident.sourceIp()
            );

            System.out.println(
                    "First seen: " + incident.firstSeen()
            );

            System.out.println(
                    "Last seen: " + incident.lastSeen()
            );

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
}