# Cybersecurity Log Analyzer

A Java-based cybersecurity application that analyzes authentication logs, identifies suspicious activity, detects potential security threats, and persistently stores security events and incidents.

## Project Status

Version: 0.1.0 (In Development)

## Implemented Features

### Log Parsing

- OpenSSH authentication log parsing
- Successful and failed login classification
- Timestamp, hostname, process ID, username, IP address, and port extraction
- Invalid user attempt identification
- IPv4 address validation
- Immutable security event models
- Buffered log file ingestion
- Malformed and unsupported entry handling

### Threat Detection

- Rule-based brute-force pattern detection
- Multiple-account targeting detection
- Successful authentication following failed attempts
- Configurable detection thresholds
- Rolling time-window analysis
- Security incident severity classification
- Original event evidence preservation
- Suspicious IP aggregation and severity ranking
- Chronological analysis of unsorted log entries

### Database Integration

- Persistent SQLite database storage
- JDBC database connectivity
- Automatic database schema initialization
- Relational event and incident storage
- Many-to-many incident evidence relationships
- SHA-256 record fingerprinting
- Duplicate event and incident prevention
- Parameterized SQL queries
- Transaction management and rollback
- Foreign key constraints and database indexes
- Event queries by source IP and username
- Incident queries by severity
- Historical database statistics

### Application

- Command-line log file analysis
- Authentication statistics
- Security incident summaries
- Suspicious IP reporting
- Configurable database location
- Executable JAR with bundled dependencies
- Automated unit and database integration testing

## Detection Rules

| Detection Rule | Default Threshold | Severity |
|---|---|---|
| Brute-force pattern | 5 failed attempts within 5 minutes | High |
| Multiple-account targeting | 3 distinct usernames within 5 minutes | Medium |
| Success after failure | 1 prior failed attempt within 5 minutes | Medium |
| Success after repeated failures | 5 prior failed attempts within 5 minutes | Critical |

Success-after-failure detection requires matching source IP, hostname, and username.

Detection thresholds are configurable through the DetectionConfig class.

Severity classifications are project-specific indicators for prioritizing investigation, not standardized risk assessments.

## Technologies

- Java 21
- Apache Maven
- SQLite
- JDBC
- SQL
- JUnit 5
- Java Regular Expressions
- Java Collections Framework
- Git and GitHub
- Visual Studio Code

## Requirements

- Java Development Kit (JDK) 21
- Apache Maven 3.9 or later

SQLite JDBC is downloaded automatically by Maven. A separate SQLite installation is not required.

## Build

```bash
mvn clean package
```

## Run

Analyze the included synthetic authentication log:

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar samples/auth.log
```

The default database is created automatically at `data/security.db`.

Specify a custom database:

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar samples/auth.log --db data/custom.db
```

View historical database statistics:

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar --db-stats
```

View statistics from a custom database:

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar --db-stats data/custom.db
```

## Example Analysis

```text
Log Analysis Summary
----------------------------------------
Total lines: 12
Parsed events: 12
Skipped lines: 0
Successful logins: 3
Failed logins: 9
Invalid user attempts: 3

Threat Detection Summary
----------------------------------------
Total incidents: 3
LOW: 0
MEDIUM: 2
HIGH: 1
CRITICAL: 0

Database Storage Summary
----------------------------------------
New events: 12
Duplicate events skipped: 0
New incidents: 3
Duplicate incidents skipped: 0
New evidence links: 10
```

Repeated analysis of the same sample file skips duplicate database records.

## Database Schema

| Table | Purpose |
|---|---|
| security_events | Stores parsed authentication events and original log messages |
| security_incidents | Stores detected incidents, severity, timestamps, and descriptions |
| incident_evidence | Associates incidents with their supporting authentication events |

The incident_evidence table implements a many-to-many relationship between security events and incidents.

Record fingerprints and unique constraints prevent identical event and incident identities from being inserted repeatedly.

## Supported Log Format

The application supports OpenSSH-style authentication logs containing ISO-8601 timestamps, IPv4 source addresses, and password or public-key authentication events.

```text
2026-11-30T10:01:12Z server01 sshd[1002]: Failed password for root from 203.0.113.42 port 52002 ssh2
```

## Architecture

```text
Authentication Logs
        |
        v
SSH Log Parser
        |
        v
Structured Security Events
        |
        v
Threat Detection Engine
        |
        v
Security Incidents
        |
        v
Security Repository
        |
        v
SQLite Database
        |
        v
Historical Security Statistics
```

## Testing

```bash
mvn test
```

Automated tests cover:

- Application startup
- Authentication log parsing
- Event validation
- File ingestion
- Threat detection
- Time-window boundaries
- Severity classification
- Suspicious IP aggregation
- Database persistence
- Duplicate prevention
- SQL parameter handling
- Transaction rollback
- Foreign key enforcement
- Incident evidence relationships
- Record fingerprinting

Database integration tests use isolated temporary databases.

## Current Limitations

- IPv6 addresses and traditional syslog timestamps are not currently supported.
- Unsupported and malformed entries are counted together as skipped lines.
- Parsed events are retained in memory during analysis.
- Threat detection is rule-based and does not establish malicious intent.
- Brute-force and multiple-account rules aggregate activity across hosts by source IP.
- Threshold-based incident groups reset after detection to reduce overlapping alerts.
- Different detection rules may reference the same evidence.
- Severity classifications are heuristic and may produce false positives.
- Threat detection operates on the current input file, not across all historical database events.
- Events with identical identifying fields are treated as duplicates.
- SQLite databases are stored locally without application-level encryption.

## Planned Features

- Advanced security analytics
- CSV and JSON report generation
- Interactive terminal dashboard
- Expanded command-line configuration

## Security and Privacy

This project is intended for educational purposes and authorized security log analysis. Synthetic authentication logs and documentation-reserved IP addresses are used for development and testing.

Generated databases and reports are excluded from Git version control.

Detected incidents indicate potentially suspicious activity and require further investigation before conclusions are drawn.