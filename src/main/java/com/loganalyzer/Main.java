package com.loganalyzer;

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
        System.out.println("========================================");
        System.out.println(getApplicationName());
        System.out.println("Version " + getVersion());
        System.out.println("========================================");
        System.out.println("Security Event Analysis & Threat Detection");
        System.out.println("Application initialized successfully.");
    }
}