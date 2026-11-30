package com.loganalyzer.model;

/**
 * Contains statistics from a database save operation.
 */
public record DatabaseSaveResult(
        long insertedEvents,
        long duplicateEvents,
        long insertedIncidents,
        long duplicateIncidents,
        long insertedEvidenceLinks
) {
}