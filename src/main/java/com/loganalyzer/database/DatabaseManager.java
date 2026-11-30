package com.loganalyzer.database;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Objects;

/**
 * Manages SQLite connections and database initialization.
 */
public class DatabaseManager {

    private final Path databasePath;

    public DatabaseManager(Path databasePath) {

        this.databasePath = Objects.requireNonNull(databasePath)
                .toAbsolutePath()
                .normalize();
    }

    public Path getDatabasePath() {
        return databasePath;
    }

    public Connection getConnection() throws SQLException {

        Connection connection = DriverManager.getConnection(
                "jdbc:sqlite:" + databasePath
        );

        try (Statement statement = connection.createStatement()) {

            statement.execute("PRAGMA foreign_keys = ON");
            statement.execute("PRAGMA busy_timeout = 5000");

            return connection;

        } catch (SQLException e) {

            connection.close();
            throw e;
        }
    }

    /**
     * Creates the database and required tables if necessary.
     */
    public void initialize() throws SQLException, IOException {

        Path parent = databasePath.getParent();

        if (parent != null) {
            Files.createDirectories(parent);
        }

        try (
                Connection connection = getConnection();
                Statement statement = connection.createStatement()
        ) {

            connection.setAutoCommit(false);

            try {

                statement.execute("""
                        CREATE TABLE IF NOT EXISTS security_events (
                            id INTEGER PRIMARY KEY,
                            event_key TEXT NOT NULL UNIQUE,
                            timestamp TEXT NOT NULL,
                            hostname TEXT NOT NULL,
                            process_id INTEGER NOT NULL,
                            event_type TEXT NOT NULL
                                CHECK(event_type IN (
                                    'SUCCESSFUL_LOGIN',
                                    'FAILED_LOGIN'
                                )),
                            authentication_method TEXT NOT NULL,
                            username TEXT NOT NULL,
                            source_ip TEXT NOT NULL,
                            source_port INTEGER NOT NULL
                                CHECK(source_port BETWEEN 1 AND 65535),
                            invalid_user INTEGER NOT NULL
                                CHECK(invalid_user IN (0, 1)),
                            raw_log TEXT NOT NULL
                        )
                        """);

                statement.execute("""
                        CREATE TABLE IF NOT EXISTS security_incidents (
                            id INTEGER PRIMARY KEY,
                            incident_key TEXT NOT NULL UNIQUE,
                            incident_type TEXT NOT NULL,
                            severity TEXT NOT NULL
                                CHECK(severity IN (
                                    'LOW',
                                    'MEDIUM',
                                    'HIGH',
                                    'CRITICAL'
                                )),
                            source_ip TEXT NOT NULL,
                            first_seen TEXT NOT NULL,
                            last_seen TEXT NOT NULL,
                            description TEXT NOT NULL
                        )
                        """);

                statement.execute("""
                        CREATE TABLE IF NOT EXISTS incident_evidence (
                            incident_id INTEGER NOT NULL,
                            event_id INTEGER NOT NULL,
                            PRIMARY KEY (incident_id, event_id),
                            FOREIGN KEY (incident_id)
                                REFERENCES security_incidents(id)
                                ON DELETE CASCADE,
                            FOREIGN KEY (event_id)
                                REFERENCES security_events(id)
                                ON DELETE CASCADE
                        )
                        """);

                statement.execute("""
                        CREATE INDEX IF NOT EXISTS idx_events_source_ip
                        ON security_events(source_ip)
                        """);

                statement.execute("""
                        CREATE INDEX IF NOT EXISTS idx_events_timestamp
                        ON security_events(timestamp)
                        """);

                statement.execute("""
                        CREATE INDEX IF NOT EXISTS idx_events_username
                        ON security_events(username)
                        """);

                statement.execute("""
                        CREATE INDEX IF NOT EXISTS idx_incidents_severity
                        ON security_incidents(severity)
                        """);

                statement.execute("""
                        CREATE INDEX IF NOT EXISTS idx_incidents_source_ip
                        ON security_incidents(source_ip)
                        """);

                statement.execute("""
                        CREATE INDEX IF NOT EXISTS idx_evidence_event
                        ON incident_evidence(event_id)
                        """);

                connection.commit();

            } catch (SQLException e) {

                connection.rollback();
                throw e;
            }
        }
    }
}