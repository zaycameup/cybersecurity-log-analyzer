package com.loganalyzer.database;

import com.loganalyzer.model.*;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Provides persistent storage and queries for security data.
 */
public class SecurityRepository {

    private final DatabaseManager databaseManager;

    public SecurityRepository(DatabaseManager databaseManager) {

        this.databaseManager =
                Objects.requireNonNull(databaseManager);
    }

    /**
     * Stores events, incidents, and evidence in one transaction.
     */
    public DatabaseSaveResult saveAnalysis(
            List<SecurityEvent> events,
            List<SecurityIncident> incidents
    ) throws SQLException {

        Objects.requireNonNull(events);
        Objects.requireNonNull(incidents);

        long insertedEvents = 0;
        long duplicateEvents = 0;
        long insertedIncidents = 0;
        long duplicateIncidents = 0;
        long insertedEvidenceLinks = 0;

        Map<String, Long> eventIds = new HashMap<>();

        try (Connection connection =
                     databaseManager.getConnection()) {

            connection.setAutoCommit(false);

            try {

                for (SecurityEvent event : events) {

                    String key = RecordFingerprint.forEvent(event);

                    int inserted = insertEvent(
                            connection,
                            event,
                            key
                    );

                    if (inserted == 1) {
                        insertedEvents++;
                    } else {
                        duplicateEvents++;
                    }

                    eventIds.put(
                            key,
                            findId(
                                    connection,
                                    """
                                    SELECT id FROM security_events
                                    WHERE event_key = ?
                                    """,
                                    key
                            )
                    );
                }

                for (SecurityIncident incident : incidents) {

                    String key =
                            RecordFingerprint.forIncident(incident);

                    int inserted = insertIncident(
                            connection,
                            incident,
                            key
                    );

                    if (inserted == 1) {
                        insertedIncidents++;
                    } else {
                        duplicateIncidents++;
                    }

                    long incidentId = findId(
                            connection,
                            """
                            SELECT id FROM security_incidents
                            WHERE incident_key = ?
                            """,
                            key
                    );

                    for (SecurityEvent evidence : incident.evidence()) {

                        String eventKey =
                                RecordFingerprint.forEvent(evidence);

                        Long eventId = eventIds.get(eventKey);

                        if (eventId == null) {

                            eventId = findId(
                                    connection,
                                    """
                                    SELECT id FROM security_events
                                    WHERE event_key = ?
                                    """,
                                    eventKey
                            );

                            eventIds.put(eventKey, eventId);
                        }

                        insertedEvidenceLinks += insertEvidence(
                                connection,
                                incidentId,
                                eventId
                        );
                    }
                }

                connection.commit();

                return new DatabaseSaveResult(
                        insertedEvents,
                        duplicateEvents,
                        insertedIncidents,
                        duplicateIncidents,
                        insertedEvidenceLinks
                );

            } catch (SQLException | RuntimeException e) {

                connection.rollback();
                throw e;
            }
        }
    }

    private int insertEvent(
            Connection connection,
            SecurityEvent event,
            String key
    ) throws SQLException {

        String sql = """
                INSERT INTO security_events (
                    event_key,
                    timestamp,
                    hostname,
                    process_id,
                    event_type,
                    authentication_method,
                    username,
                    source_ip,
                    source_port,
                    invalid_user,
                    raw_log
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(event_key) DO NOTHING
                """;

        try (PreparedStatement statement =
                     connection.prepareStatement(sql)) {

            statement.setString(1, key);
            statement.setString(2, event.timestamp().toString());
            statement.setString(3, event.hostname());
            statement.setInt(4, event.processId());
            statement.setString(5, event.eventType().name());
            statement.setString(6, event.authenticationMethod());
            statement.setString(7, event.username());
            statement.setString(8, event.sourceIp());
            statement.setInt(9, event.sourcePort());
            statement.setInt(10, event.invalidUser() ? 1 : 0);
            statement.setString(11, event.rawLog());

            return statement.executeUpdate();
        }
    }

    private int insertIncident(
            Connection connection,
            SecurityIncident incident,
            String key
    ) throws SQLException {

        String sql = """
                INSERT INTO security_incidents (
                    incident_key,
                    incident_type,
                    severity,
                    source_ip,
                    first_seen,
                    last_seen,
                    description
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_key) DO NOTHING
                """;

        try (PreparedStatement statement =
                     connection.prepareStatement(sql)) {

            statement.setString(1, key);
            statement.setString(2, incident.incidentType().name());
            statement.setString(3, incident.severity().name());
            statement.setString(4, incident.sourceIp());
            statement.setString(5, incident.firstSeen().toString());
            statement.setString(6, incident.lastSeen().toString());
            statement.setString(7, incident.description());

            return statement.executeUpdate();
        }
    }

    private int insertEvidence(
            Connection connection,
            long incidentId,
            long eventId
    ) throws SQLException {

        String sql = """
                INSERT INTO incident_evidence (
                    incident_id,
                    event_id
                )
                VALUES (?, ?)
                ON CONFLICT(incident_id, event_id) DO NOTHING
                """;

        try (PreparedStatement statement =
                     connection.prepareStatement(sql)) {

            statement.setLong(1, incidentId);
            statement.setLong(2, eventId);

            return statement.executeUpdate();
        }
    }

    private long findId(
            Connection connection,
            String sql,
            String key
    ) throws SQLException {

        try (PreparedStatement statement =
                     connection.prepareStatement(sql)) {

            statement.setString(1, key);

            try (ResultSet result = statement.executeQuery()) {

                if (result.next()) {
                    return result.getLong("id");
                }

                throw new SQLException(
                        "Referenced database record was not found."
                );
            }
        }
    }

    /**
     * Retrieves all stored authentication events.
     */
    public List<SecurityEvent> findAllEvents()
            throws SQLException {

        return queryEvents(
                "SELECT * FROM security_events",
                null
        );
    }

    /**
     * Retrieves authentication events associated with an IP.
     */
    public List<SecurityEvent> findEventsByIp(String ip)
            throws SQLException {

        Objects.requireNonNull(ip);

        return queryEvents(
                """
                SELECT * FROM security_events
                WHERE source_ip = ?
                """,
                ip
        );
    }

    /**
     * Retrieves authentication events associated with a username.
     */
    public List<SecurityEvent> findEventsByUsername(String username)
            throws SQLException {

        Objects.requireNonNull(username);

        return queryEvents(
                """
                SELECT * FROM security_events
                WHERE username = ?
                """,
                username
        );
    }

    private List<SecurityEvent> queryEvents(
            String sql,
            String parameter
    ) throws SQLException {

        List<SecurityEvent> events = new ArrayList<>();

        try (
                Connection connection =
                        databaseManager.getConnection();

                PreparedStatement statement =
                        connection.prepareStatement(sql)
        ) {

            if (parameter != null) {
                statement.setString(1, parameter);
            }

            try (ResultSet result = statement.executeQuery()) {

                while (result.next()) {
                    events.add(mapEvent(result));
                }
            }
        }

        events.sort(
                java.util.Comparator.comparing(
                        SecurityEvent::timestamp
                )
        );

        return List.copyOf(events);
    }

    private SecurityEvent mapEvent(ResultSet result)
            throws SQLException {

        return new SecurityEvent(
                Instant.parse(result.getString("timestamp")),
                result.getString("hostname"),
                result.getInt("process_id"),
                EventType.valueOf(
                        result.getString("event_type")
                ),
                result.getString("authentication_method"),
                result.getString("username"),
                result.getString("source_ip"),
                result.getInt("source_port"),
                result.getInt("invalid_user") == 1,
                result.getString("raw_log")
        );
    }

    /**
     * Retrieves all stored security incidents.
     */
    public List<SecurityIncident> findAllIncidents()
            throws SQLException {

        return queryIncidents(
                "SELECT * FROM security_incidents",
                null
        );
    }

    /**
     * Retrieves incidents matching a severity classification.
     */
    public List<SecurityIncident> findIncidentsBySeverity(
            Severity severity
    ) throws SQLException {

        Objects.requireNonNull(severity);

        return queryIncidents(
                """
                SELECT * FROM security_incidents
                WHERE severity = ?
                """,
                severity.name()
        );
    }

    private List<SecurityIncident> queryIncidents(
            String sql,
            String parameter
    ) throws SQLException {

        List<SecurityIncident> incidents = new ArrayList<>();

        try (
                Connection connection =
                        databaseManager.getConnection();

                PreparedStatement statement =
                        connection.prepareStatement(sql)
        ) {

            if (parameter != null) {
                statement.setString(1, parameter);
            }

            try (ResultSet result = statement.executeQuery()) {

                while (result.next()) {

                    long incidentId = result.getLong("id");

                    List<SecurityEvent> evidence =
                            findEvidence(connection, incidentId);

                    Set<String> usernames = evidence.stream()
                            .map(SecurityEvent::username)
                            .collect(Collectors.toSet());

                    incidents.add(new SecurityIncident(
                            IncidentType.valueOf(
                                    result.getString("incident_type")
                            ),
                            Severity.valueOf(
                                    result.getString("severity")
                            ),
                            result.getString("source_ip"),
                            Instant.parse(
                                    result.getString("first_seen")
                            ),
                            Instant.parse(
                                    result.getString("last_seen")
                            ),
                            usernames,
                            evidence,
                            result.getString("description")
                    ));
                }
            }
        }

        incidents.sort(
                java.util.Comparator.comparing(
                        SecurityIncident::severity
                ).reversed()
                        .thenComparing(SecurityIncident::firstSeen)
                        .thenComparing(SecurityIncident::sourceIp)
                        .thenComparing(SecurityIncident::incidentType)
        );

        return List.copyOf(incidents);
    }

    private List<SecurityEvent> findEvidence(
            Connection connection,
            long incidentId
    ) throws SQLException {

        String sql = """
                SELECT e.*
                FROM security_events e
                JOIN incident_evidence ie
                    ON e.id = ie.event_id
                WHERE ie.incident_id = ?
                """;

        List<SecurityEvent> evidence = new ArrayList<>();

        try (PreparedStatement statement =
                     connection.prepareStatement(sql)) {

            statement.setLong(1, incidentId);

            try (ResultSet result = statement.executeQuery()) {

                while (result.next()) {
                    evidence.add(mapEvent(result));
                }
            }
        }

        evidence.sort(
                java.util.Comparator.comparing(
                        SecurityEvent::timestamp
                )
        );

        return List.copyOf(evidence);
    }

    /**
     * Calculates cumulative database statistics.
     */
    public DatabaseStatistics getStatistics()
            throws SQLException {

        String sql = """
                SELECT
                    (SELECT COUNT(*)
                     FROM security_events) AS total_events,

                    (SELECT COUNT(*)
                     FROM security_events
                     WHERE event_type = 'SUCCESSFUL_LOGIN')
                     AS successful_logins,

                    (SELECT COUNT(*)
                     FROM security_events
                     WHERE event_type = 'FAILED_LOGIN')
                     AS failed_logins,

                    (SELECT COUNT(*)
                     FROM security_events
                     WHERE invalid_user = 1)
                     AS invalid_users,

                    (SELECT COUNT(DISTINCT source_ip)
                     FROM security_events)
                     AS unique_ips,

                    (SELECT COUNT(*)
                     FROM security_incidents)
                     AS total_incidents,

                    (SELECT COUNT(*)
                     FROM security_incidents
                     WHERE severity = 'LOW')
                     AS low_incidents,

                    (SELECT COUNT(*)
                     FROM security_incidents
                     WHERE severity = 'MEDIUM')
                     AS medium_incidents,

                    (SELECT COUNT(*)
                     FROM security_incidents
                     WHERE severity = 'HIGH')
                     AS high_incidents,

                    (SELECT COUNT(*)
                     FROM security_incidents
                     WHERE severity = 'CRITICAL')
                     AS critical_incidents,

                    (SELECT COUNT(*)
                     FROM incident_evidence)
                     AS evidence_links
                """;

        try (
                Connection connection =
                        databaseManager.getConnection();

                PreparedStatement statement =
                        connection.prepareStatement(sql);

                ResultSet result = statement.executeQuery()
        ) {

            if (!result.next()) {
                throw new SQLException(
                        "Unable to retrieve database statistics."
                );
            }

            return new DatabaseStatistics(
                    result.getLong("total_events"),
                    result.getLong("successful_logins"),
                    result.getLong("failed_logins"),
                    result.getLong("invalid_users"),
                    result.getLong("unique_ips"),
                    result.getLong("total_incidents"),
                    result.getLong("low_incidents"),
                    result.getLong("medium_incidents"),
                    result.getLong("high_incidents"),
                    result.getLong("critical_incidents"),
                    result.getLong("evidence_links")
            );
        }
    }
}