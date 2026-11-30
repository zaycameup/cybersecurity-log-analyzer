package com.loganalyzer.dashboard;

import com.loganalyzer.model.*;

import java.io.PrintWriter;
import java.util.List;
import java.util.Locale;

public final class DashboardRenderer {

    private static final String RESET = "\u001B[0m";
    private static final String CYAN = "\u001B[36m";
    private static final String GREEN = "\u001B[32m";
    private static final String YELLOW = "\u001B[33m";
    private static final String RED = "\u001B[31m";
    private static final String MAGENTA = "\u001B[35m";

    private final boolean colorEnabled;

    public DashboardRenderer(boolean colorEnabled) {
        this.colorEnabled = colorEnabled;
    }

    public void render(
            PrintWriter out,
            SecurityAnalytics analytics,
            List<SuspiciousIpSummary> suspiciousIps
    ) {

        String divider = "=".repeat(64);

        out.println(paint(divider, CYAN));
        out.println(paint("CYBERSECURITY LOG ANALYZER", CYAN));
        out.println("Security Operations Dashboard | v0.1.0");
        out.println(paint(divider, CYAN));

        out.println("Generated: " + analytics.generatedAt());
        out.println();

        out.printf("Total events:       %d%n",
                analytics.totalEvents());

        out.printf("Failed logins:      %d%n",
                analytics.failedLogins());

        out.printf("Successful logins:  %d%n",
                analytics.successfulLogins());

        out.printf("Suspicious IPs:     %d%n",
                analytics.suspiciousIpCount());

        out.printf("Total incidents:    %d%n",
                analytics.totalIncidents());

        out.println();
        out.println(paint("AUTHENTICATION OVERVIEW", CYAN));

        printBar(out, "Failed",
                analytics.failureRate(), RED);

        printBar(out, "Successful",
                analytics.successRate(), GREEN);

        out.println();
        out.println(paint("INCIDENT SEVERITY", CYAN));

        for (Severity severity : List.of(
                Severity.CRITICAL,
                Severity.HIGH,
                Severity.MEDIUM,
                Severity.LOW
        )) {

            long count = analytics.severityDistribution()
                    .getOrDefault(severity, 0L);

            double percentage = analytics.totalIncidents() == 0
                    ? 0.0
                    : count * 100.0 / analytics.totalIncidents();

            printBar(out, severity.name(),
                    percentage, severityColor(severity));

            out.println("  Incidents: " + count);
        }

        out.println();
        out.println(paint("TOP SUSPICIOUS IP ADDRESSES", CYAN));

        out.printf("%-16s %-10s %8s %10s%n",
                "IP Address", "Severity", "Failed", "Incidents");

        if (suspiciousIps.isEmpty()) {
            out.println("No suspicious IP addresses recorded.");
        }

        for (SuspiciousIpSummary ip :
                suspiciousIps.stream().limit(10).toList()) {

            out.printf("%-16s %s %8d %10d%n",
                    ip.sourceIp(),
                    paint(
                            String.format("%-10s", ip.highestSeverity()),
                            severityColor(ip.highestSeverity())
                    ),
                    ip.failedLogins(),
                    ip.incidentCount());
        }

        out.println();
        out.println(paint("MOST TARGETED ACCOUNTS", CYAN));

        for (var account : analytics.accountActivity()
                .stream()
                .filter(a -> a.failedLogins() > 0)
                .limit(5)
                .toList()) {

            out.printf("%-20s %d failed attempts%n",
                    safeText(account.username()),
                    account.failedLogins());
        }

        out.println();
        out.println(paint(divider, CYAN));
        out.println(paint("Database connected", GREEN));
        out.println("Historical security events: "
                + analytics.totalEvents());

        out.flush();
    }

    private void printBar(
            PrintWriter out,
            String label,
            double percentage,
            String color
    ) {

        int width = 30;

        int filled = (int) Math.round(
                Math.max(0, Math.min(100, percentage))
                        * width / 100.0
        );

        String bar = "#".repeat(filled)
                + "-".repeat(width - filled);

        out.printf(Locale.ROOT,
                "%-12s [%s] %6.1f%%%n",
                label,
                paint(bar, color),
                percentage);
    }

    private String severityColor(Severity severity) {

        return switch (severity) {
            case CRITICAL -> MAGENTA;
            case HIGH -> RED;
            case MEDIUM -> YELLOW;
            case LOW -> GREEN;
        };
    }

    private String paint(String value, String color) {
        return colorEnabled
                ? color + value + RESET
                : value;
    }

    private String safeText(String value) {
        return value.replaceAll("\\p{Cntrl}", "?");
    }
}