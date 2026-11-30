package com.loganalyzer;

import com.loganalyzer.cli.SecurityCommand;
import picocli.CommandLine;

import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

public class Main {

    public static final String VERSION = "0.1.0";

    private static final Set<String> COMMANDS = Set.of(
            "analyze",
            "dashboard",
            "stats",
            "analytics",
            "export"
    );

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

        return run(
                args,
                new PrintWriter(System.out, true),
                new PrintWriter(System.err, true)
        );
    }

    public static int run(
            String[] args,
            PrintWriter out,
            PrintWriter err
    ) {

        CommandLine commandLine =
                new CommandLine(new SecurityCommand());

        commandLine.setOut(out);
        commandLine.setErr(err);

        try {

            return commandLine.execute(normalizeArguments(args));

        } catch (IllegalArgumentException e) {

            err.println("Error: " + e.getMessage());

            return 2;

        } finally {

            out.flush();
            err.flush();
        }
    }

    private static String[] normalizeArguments(String[] args) {

        if (args.length == 0) {
            return new String[]{"--help"};
        }

        String first = args[0];

        if (first.equals("--db-stats")
                || first.equals("--analytics")
                || first.equals("--dashboard")) {

            if (args.length > 2) {
                throw new IllegalArgumentException(
                        "Expected at most one database path."
                );
            }

            String command = switch (first) {
                case "--db-stats" -> "stats";
                case "--analytics" -> "analytics";
                default -> "dashboard";
            };

            if (args.length == 2) {
                return new String[]{command, "--db", args[1]};
            }

            return new String[]{command};
        }

        if (first.equals("--export")) {

            if (args.length > 3) {
                throw new IllegalArgumentException(
                        "Expected report directory and optional database path."
                );
            }

            List<String> normalized = new ArrayList<>();

            normalized.add("export");

            if (args.length >= 2) {
                normalized.add("--output");
                normalized.add(args[1]);
            }

            if (args.length == 3) {
                normalized.add("--db");
                normalized.add(args[2]);
            }

            return normalized.toArray(String[]::new);
        }

        if (COMMANDS.contains(first) || first.startsWith("-")) {
            return args.clone();
        }

        List<String> normalized = new ArrayList<>();

        normalized.add("analyze");
        normalized.addAll(Arrays.asList(args));

        return normalized.toArray(String[]::new);
    }
}