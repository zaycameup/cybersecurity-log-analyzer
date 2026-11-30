package com.loganalyzer;

import com.loganalyzer.model.LogReadResult;
import com.loganalyzer.parser.LogFileReader;

import java.io.IOException;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;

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

            printSummary(logPath, result);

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
        System.out.println("Log analysis completed successfully.");
    }
}