# Cybersecurity Log Analyzer

A Java-based cybersecurity application that analyzes authentication logs, detects potentially suspicious activity, persistently stores security records, calculates historical analytics, and generates structured security reports.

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

### Security Analytics

- Authentication success and failure rates
- Unique source IP and username counts
- Suspicious IP percentages
- Source IP activity rankings
- Targeted account rankings
- Hourly authentication activity in UTC
- Incident severity distribution
- Incident type distribution
- Historical event timestamp ranges

### Reporting

- Structured JSON analytics using Jackson
- CSV security event reports
- CSV security incident reports
- CSV suspicious IP reports
- CSV account activity reports
- CSV hourly activity reports
- Configurable report output directory
- UTF-8 encoding
- CSV field escaping
- Spreadsheet formula injection mitigation

### Application

- Command-line log file analysis
- Authentication statistics
- Security incident summaries
- Historical analytics
- Configurable database location
- Executable JAR with bundled dependencies
- Automated unit and integration testing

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
- Jackson
- JUnit 5
- Java Regular Expressions
- Java Collections Framework
- Git and GitHub
- Visual Studio Code

## Requirements

- Java Development Kit (JDK) 21
- Apache Maven 3.9 or later

Maven automatically downloads the required dependencies. A separate SQLite installation is not required.

## Build

```bash
mvn clean package
```

## Usage

### Analyze Authentication Logs

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar samples/auth.log
```

The default database is created automatically at `data/security.db`.

### Specify a Custom Database

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar samples/auth.log --db data/custom.db
```

### View Historical Database Statistics

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar --db-stats
```

### View Historical Security Analytics

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar --analytics
```

### Generate Security Reports

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar --export
```

Reports are generated in the `reports/` directory.

### Specify a Custom Report Directory

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar --export reports/custom
```

### Export Reports from a Custom Database

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar --export reports/custom data/custom.db
```

### Display Help

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar --help
```

## Example Analytics

The included synthetic sample contains 12 authentication events and three detectable security incidents.

| Metric | Value |
|---|---:|
| Total events | 12 |
| Successful logins | 3 |
| Failed logins | 9 |
| Invalid user attempts | 3 |
| Authentication success rate | 25% |
| Authentication failure rate | 75% |
| Unique source IPs | 5 |
| Unique usernames | 6 |
| Suspicious source IPs | 3 |
| Suspicious IP rate | 60% |
| Total incidents | 3 |
| High severity incidents | 1 |
| Medium severity incidents | 2 |

These results assume the database contains only the included sample records.

## Generated Reports

| File | Description |
|---|---|
| security-summary.json | Complete historical analytics |
| security-events.csv | Stored authentication events |
| security-incidents.csv | Detected security incidents |
| suspicious-ips.csv | Suspicious IP statistics |
| account-activity.csv | Authentication statistics by username |
| hourly-activity.csv | Authentication activity by UTC hour |

Reports are generated from persisted database records. Repeated exports overwrite files with the same names in the selected output directory.

CSV percentage columns use values between 0 and 100.

## Database Schema

| Table | Purpose |
|---|---|
| security_events | Stores parsed authentication events and original log messages |
| security_incidents | Stores detected incidents, severity, timestamps, and descriptions |
| incident_evidence | Associates incidents with supporting authentication events |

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
Security Analytics Service
        |
        v
Report Exporter
        |
        +---- JSON Reports
        |
        +---- CSV Reports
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
- Authentication analytics
- IP and account rankings
- Hourly activity aggregation
- JSON serialization
- CSV report generation
- CSV field escaping
- Spreadsheet formula injection mitigation

Database and report integration tests use isolated temporary directories.

## Current Limitations

- IPv6 addresses and traditional syslog timestamps are not currently supported.
- Unsupported and malformed entries are counted together as skipped lines.
- Parsed events and historical analytics are retained in memory during processing.
- Threat detection is rule-based and does not establish malicious intent.
- Brute-force and multiple-account rules aggregate activity across hosts by source IP.
- Threshold-based incident groups reset after detection to reduce overlapping alerts.
- Different detection rules may reference the same evidence.
- Severity classifications are heuristic and may produce false positives.
- Threat detection operates on the current input file, not across all historical database events.
- Events with identical identifying fields are treated as duplicates.
- SQLite databases are stored locally without application-level encryption.
- Hourly analytics include only intervals containing recorded events.
- Report exports overwrite existing report files and are not transactional as a group.
- CSV formula protection mitigates common spreadsheet risks but does not guarantee safety in every spreadsheet application.

## Planned Features

- Interactive terminal dashboard
- Expanded command-line configuration
- Final application validation
- Portfolio documentation and screenshots

## Security and Privacy

This project is intended for educational purposes and authorized security log analysis. Synthetic authentication logs and documentation-reserved IP addresses are used for development and testing.

Generated databases and reports are excluded from Git version control.

Reports may contain sensitive authentication information, including usernames, IP addresses, and original log messages. Store and share them appropriately.

Detected incidents indicate potentially suspicious activity and require further investigation before conclusions are drawn.