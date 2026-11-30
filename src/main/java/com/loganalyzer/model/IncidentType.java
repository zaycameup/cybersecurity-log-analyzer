package com.loganalyzer.model;

/**
 * Supported threat detection categories.
 */
public enum IncidentType {

    BRUTE_FORCE("Brute-force authentication pattern"),

    MULTIPLE_ACCOUNT_TARGETING("Multiple-account targeting"),

    SUCCESS_AFTER_FAILURE("Successful login following failure");

    private final String description;

    IncidentType(String description) {
        this.description = description;
    }

    public String getDescription() {
        return description;
    }
}