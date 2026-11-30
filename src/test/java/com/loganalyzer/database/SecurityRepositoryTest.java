package com.loganalyzer.database;

import com.loganalyzer.detection.ThreatDetectionEngine;
import com.loganalyzer.model.*;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class SecurityRepositoryTest {

    @TempDir
    Path tempDirectory;

    private DatabaseManager manager;

    private SecurityRepository repository;

    private static final String IP = "203.0.113.42";

    private static final Instant BASE_TIME =
            Instant.parse("2026-11-30T10:00:00Z");

    @BeforeEach
    void setUp() throws Exception {

        manager = new DatabaseManager(
                tempDirectory.resolve("test.db")
        );

        manager.initialize();

        repository = new SecurityRepository(manager);
    }

    private SecurityEvent event(
            long seconds,
            String ip,
            String username,
            EventType type
    ) {

        return new SecurityEvent(
                BASE_TIME.plusSeconds(seconds),
                "server01",
                1001,
                type,
                "password",
                username,
                ip,
                52001,
                false,
                "Synthetic authentication event " + seconds
        );
    }

    private List<SecurityEvent> repeatedFailures() {

        List<SecurityEvent> events = new ArrayList<>();

        for (int i = 0; i < 5; i++) {

            events.add(event(
                    i * 10L,
                    IP,
                    "root",
                    EventType.FAILED_LOGIN
            ));
        }

        return events;
    }

    private List<SecurityIncident> detect(
            List<SecurityEvent> events
    ) {

        return new ThreatDetectionEngine().detect(events);
    }

    @Test
    void testDatabaseCreated() {

        assertTrue(
                Files.exists(manager.getDatabasePath())
        );
    }

    @Test
    void testInitializationIsRepeatable() throws Exception {

        manager.initialize();

        assertEquals(
                0,
                repository.getStatistics().totalEvents()
        );
    }

    @Test
    void testEmptyDatabaseStatistics() throws Exception {

        DatabaseStatistics stats =
                repository.getStatistics();

        assertEquals(0, stats.totalEvents());
        assertEquals(0, stats.totalIncidents());
        assertEquals(0, stats.totalEvidenceLinks());
    }

    @Test
    void testSaveSingleEvent() throws Exception {

        SecurityEvent event = event(
                0,
                IP,
                "root",
                EventType.FAILED_LOGIN
        );

        DatabaseSaveResult result =
                repository.saveAnalysis(
                        List.of(event),
                        List.of()
                );

        assertEquals(1, result.insertedEvents());
        assertEquals(0, result.duplicateEvents());
        assertEquals(1, repository.findAllEvents().size());
    }

    @Test
    void testEventRoundTrip() throws Exception {

        SecurityEvent original = event(
                0,
                IP,
                "admin",
                EventType.SUCCESSFUL_LOGIN
        );

        repository.saveAnalysis(
                List.of(original),
                List.of()
        );

        assertEquals(
                original,
                repository.findAllEvents().getFirst()
        );
    }

    @Test
    void testDuplicateEventPrevention() throws Exception {

        List<SecurityEvent> events = repeatedFailures();

        repository.saveAnalysis(events, List.of());

        DatabaseSaveResult second =
                repository.saveAnalysis(events, List.of());

        assertEquals(0, second.insertedEvents());
        assertEquals(5, second.duplicateEvents());
        assertEquals(5, repository.findAllEvents().size());
    }

    @Test
    void testDuplicateEventsWithinSameImport() throws Exception {

        SecurityEvent event = repeatedFailures().getFirst();

        DatabaseSaveResult result =
                repository.saveAnalysis(
                        List.of(event, event),
                        List.of()
                );

        assertEquals(1, result.insertedEvents());
        assertEquals(1, result.duplicateEvents());
    }

    @Test
    void testSaveIncidentAndEvidence() throws Exception {

        List<SecurityEvent> events = repeatedFailures();

        DatabaseSaveResult result =
                repository.saveAnalysis(
                        events,
                        detect(events)
                );

        assertEquals(5, result.insertedEvents());
        assertEquals(1, result.insertedIncidents());
        assertEquals(5, result.insertedEvidenceLinks());
    }

    @Test
    void testIncidentRoundTrip() throws Exception {

        List<SecurityEvent> events = repeatedFailures();

        SecurityIncident original =
                detect(events).getFirst();

        repository.saveAnalysis(
                events,
                List.of(original)
        );

        SecurityIncident stored =
                repository.findAllIncidents().getFirst();

        assertEquals(original, stored);
    }

    @Test
    void testDuplicateIncidentPrevention() throws Exception {

        List<SecurityEvent> events = repeatedFailures();

        List<SecurityIncident> incidents = detect(events);

        repository.saveAnalysis(events, incidents);

        DatabaseSaveResult second =
                repository.saveAnalysis(events, incidents);

        assertEquals(0, second.insertedIncidents());
        assertEquals(1, second.duplicateIncidents());
        assertEquals(0, second.insertedEvidenceLinks());
        assertEquals(1, repository.findAllIncidents().size());
    }

    @Test
    void testFindEventsByIp() throws Exception {

        List<SecurityEvent> events = repeatedFailures();

        events.add(event(
                60,
                "192.0.2.10",
                "admin",
                EventType.SUCCESSFUL_LOGIN
        ));

        repository.saveAnalysis(events, List.of());

        assertEquals(
                5,
                repository.findEventsByIp(IP).size()
        );

        assertEquals(
                1,
                repository.findEventsByIp("192.0.2.10").size()
        );
    }

    @Test
    void testFindEventsByUsername() throws Exception {

        List<SecurityEvent> events = repeatedFailures();

        events.add(event(
                60,
                IP,
                "admin",
                EventType.SUCCESSFUL_LOGIN
        ));

        repository.saveAnalysis(events, List.of());

        assertEquals(
                5,
                repository.findEventsByUsername("root").size()
        );

        assertEquals(
                1,
                repository.findEventsByUsername("admin").size()
        );
    }

    @Test
    void testFindIncidentsBySeverity() throws Exception {

        List<SecurityEvent> events = repeatedFailures();

        repository.saveAnalysis(events, detect(events));

        assertEquals(
                1,
                repository.findIncidentsBySeverity(
                        Severity.HIGH
                ).size()
        );

        assertTrue(
                repository.findIncidentsBySeverity(
                        Severity.CRITICAL
                ).isEmpty()
        );
    }

    @Test
    void testUnknownIpReturnsEmptyResults() throws Exception {

        assertTrue(
                repository.findEventsByIp("192.0.2.99").isEmpty()
        );
    }

    @Test
    void testPreparedStatementHandlesSpecialCharacters()
            throws Exception {

        String username = "user'example";

        SecurityEvent event = event(
                0,
                IP,
                username,
                EventType.FAILED_LOGIN
        );

        repository.saveAnalysis(
                List.of(event),
                List.of()
        );

        assertEquals(
                1,
                repository.findEventsByUsername(username).size()
        );
    }

    @Test
    void testQueryInputCannotAlterSqlStructure()
            throws Exception {

        repository.saveAnalysis(
                repeatedFailures(),
                List.of()
        );

        assertTrue(
                repository.findEventsByUsername(
                        "' OR 1=1 --"
                ).isEmpty()
        );

        assertEquals(
                5,
                repository.findAllEvents().size()
        );
    }

    @Test
    void testHistoricalStatistics() throws Exception {

        List<SecurityEvent> events = repeatedFailures();

        events.add(event(
                60,
                "192.0.2.10",
                "admin",
                EventType.SUCCESSFUL_LOGIN
        ));

        repository.saveAnalysis(events, detect(events));

        DatabaseStatistics stats =
                repository.getStatistics();

        assertEquals(6, stats.totalEvents());
        assertEquals(5, stats.failedLogins());
        assertEquals(1, stats.successfulLogins());
        assertEquals(2, stats.uniqueSourceIps());
        assertEquals(1, stats.totalIncidents());
        assertEquals(1, stats.highIncidents());
        assertEquals(5, stats.totalEvidenceLinks());
    }

    @Test
    void testPersistenceAcrossRepositoryInstances()
            throws Exception {

        repository.saveAnalysis(
                repeatedFailures(),
                List.of()
        );

        DatabaseManager reopenedManager =
                new DatabaseManager(manager.getDatabasePath());

        reopenedManager.initialize();

        SecurityRepository reopenedRepository =
                new SecurityRepository(reopenedManager);

        assertEquals(
                5,
                reopenedRepository.findAllEvents().size()
        );
    }

    @Test
    void testTransactionRollbackOnMissingEvidence()
            throws Exception {

        List<SecurityEvent> events = repeatedFailures();

        List<SecurityIncident> incidents = detect(events);

        assertThrows(
                SQLException.class,
                () -> repository.saveAnalysis(
                        List.of(events.getFirst()),
                        incidents
                )
        );

        DatabaseStatistics stats =
                repository.getStatistics();

        assertEquals(0, stats.totalEvents());
        assertEquals(0, stats.totalIncidents());
        assertEquals(0, stats.totalEvidenceLinks());
    }

    @Test
    void testForeignKeyEnforcement() throws Exception {

        try (
                Connection connection = manager.getConnection();
                Statement statement = connection.createStatement()
        ) {

            assertThrows(
                    SQLException.class,
                    () -> statement.executeUpdate("""
                            INSERT INTO incident_evidence
                            (incident_id, event_id)
                            VALUES (999, 999)
                            """)
            );
        }
    }

    @Test
    void testEvidenceSharedAcrossIncidents() throws Exception {

        List<SecurityEvent> events = repeatedFailures();

        events.add(event(
                60,
                IP,
                "root",
                EventType.SUCCESSFUL_LOGIN
        ));

        List<SecurityIncident> incidents = detect(events);

        repository.saveAnalysis(events, incidents);

        DatabaseStatistics stats =
                repository.getStatistics();

        assertEquals(6, stats.totalEvents());
        assertEquals(2, stats.totalIncidents());
        assertEquals(11, stats.totalEvidenceLinks());
    }

    @Test
    void testEmptyAnalysis() throws Exception {

        DatabaseSaveResult result =
                repository.saveAnalysis(
                        List.of(),
                        List.of()
                );

        assertEquals(0, result.insertedEvents());
        assertEquals(0, result.insertedIncidents());
        assertEquals(0, result.insertedEvidenceLinks());
    }

    @Test
    void testPreviouslyStoredEvidenceCanBeLinked()
            throws Exception {

        List<SecurityEvent> events = repeatedFailures();

        repository.saveAnalysis(events, List.of());

        DatabaseSaveResult result =
                repository.saveAnalysis(
                        List.of(),
                        detect(events)
                );

        assertEquals(0, result.insertedEvents());
        assertEquals(1, result.insertedIncidents());
        assertEquals(5, result.insertedEvidenceLinks());
    }

    @Test
    void testResultsAreImmutable() throws Exception {

        repository.saveAnalysis(
                repeatedFailures(),
                List.of()
        );

        List<SecurityEvent> events =
                repository.findAllEvents();

        assertThrows(
                UnsupportedOperationException.class,
                events::clear
        );
    }

    @Test
    void testInvalidUserStatistics() throws Exception {

        SecurityEvent invalidUser = new SecurityEvent(
                BASE_TIME,
                "server01",
                1001,
                EventType.FAILED_LOGIN,
                "password",
                "guest",
                IP,
                52001,
                true,
                "Synthetic invalid user attempt"
        );

        repository.saveAnalysis(
                List.of(invalidUser),
                List.of()
        );

        assertEquals(
                1,
                repository.getStatistics().invalidUserAttempts()
        );
    }
}