package com.loganalyzer.report;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;

/**
 * Writes CSV reports with field escaping and spreadsheet safety.
 */
public final class CsvReportWriter implements AutoCloseable {

    private final BufferedWriter writer;

    public CsvReportWriter(Path path) throws IOException {

        Objects.requireNonNull(path);

        Path parent = path.toAbsolutePath().getParent();

        if (parent != null) {
            Files.createDirectories(parent);
        }

        writer = Files.newBufferedWriter(
                path,
                StandardCharsets.UTF_8
        );
    }

    public void writeRow(Object... values) throws IOException {

        for (int i = 0; i < values.length; i++) {

            if (i > 0) {
                writer.write(",");
            }

            writer.write(escape(values[i]));
        }

        writer.write("\r\n");
    }

    public static String escape(Object value) {

        if (value == null) {
            return "";
        }

        String text = value.toString();

        if (value instanceof CharSequence) {
            text = protectSpreadsheetField(text);
        }

        boolean requiresQuotes =
                text.contains(",")
                        || text.contains("\"")
                        || text.contains("\n")
                        || text.contains("\r");

        if (requiresQuotes) {

            return "\"" + text.replace("\"", "\"\"") + "\"";
        }

        return text;
    }

    private static String protectSpreadsheetField(String text) {

        if (text.isEmpty()) {
            return text;
        }

        char first = text.charAt(0);

        String stripped = text.stripLeading();

        if (first == '\t'
                || first == '\r'
                || first == '\n') {

            return "'" + text;
        }

        if (!stripped.isEmpty()) {

            char leading = stripped.charAt(0);

            if (leading == '='
                    || leading == '+'
                    || leading == '-'
                    || leading == '@') {

                return "'" + text;
            }
        }

        return text;
    }

    @Override
    public void close() throws IOException {
        writer.close();
    }
}