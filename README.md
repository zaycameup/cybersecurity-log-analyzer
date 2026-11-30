# Cybersecurity Log Analyzer

A Java-based cybersecurity application that analyzes authentication logs, detects potentially suspicious activity, persistently stores security records, calculates historical analytics, and generates structured security reports through a command-line interface.

## Project Status

Version: 0.1.0 — Final Validation Pending

## Features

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

- Persistent SQLite storage using JDBC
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
- Incident severity and type distributions
- Historical event timestamp ranges

### Reporting

- Structured JSON analytics using Jackson
- Five CSV security reports
- Configurable report output directory
- UTF-8 encoding
- CSV field escaping
- Spreadsheet formula injection mitigation

### Dashboard and CLI

- Picocli command framework
- Terminal security operations dashboard
- ANSI color-coded severity indicators
- ASCII authentication and severity charts
- Historical security dashboard
- Current input file dashboard
- Configurable detection thresholds
- Configurable database and report paths
- Automatically generated command help
- Plain-text output mode
- Backward-compatible command syntax
- Automated unit and integration testing

## Technologies

- Java 21
- Apache Maven
- SQLite
- JDBC and SQL
- Jackson
- Picocli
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

The executable JAR is generated in the target directory.

## Usage

### Display Help

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar --help
```

### Display Version

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar --version
```

### Analyze Authentication Logs

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar analyze samples/auth.log
```

### Display Historical Dashboard

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar dashboard
```

### Force Color Output

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar dashboard --color
```

### Disable Color Output

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar dashboard --no-color
```

### Analyze Logs with Dashboard

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar analyze samples/auth.log --dashboard
```

### Customize Detection Thresholds

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar analyze samples/auth.log --brute-force-threshold 4 --multiple-account-threshold 3 --success-after-failure-threshold 1 --window-minutes 10
```

### Specify a Custom Database

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar analyze samples/auth.log --db data/custom.db
```

### Display Historical Statistics

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar stats
```

### Display Historical Analytics

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar analytics
```

### Export Security Reports

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar export
```

### Specify a Custom Report Directory

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar export --output reports/custom
```

### Export from a Custom Database

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar export --db data/custom.db --output reports/custom
```

## Command Reference

| Command | Description |
|---|---|
| analyze | Analyze and persist authentication logs |
| dashboard | Display historical security dashboard |
| stats | Display historical database statistics |
| analytics | Display historical security analytics |
| export | Generate CSV and JSON reports |

Use the --help option after any command to view its available options.

## Detection Configuration

| Option | Default | Minimum |
|---|---:|---:|
| --brute-force-threshold | 5 | 2 |
| --multiple-account-threshold | 3 | 2 |
| --success-after-failure-threshold | 1 | 1 |
| --window-minutes | 5 | 1 |

### Detection Rules

| Rule | Default threshold | Severity |
|---|---|---|
| Brute-force pattern | 5 failures within 5 minutes | High |
| Multiple-account targeting | 3 distinct usernames within 5 minutes | Medium |
| Success after failure | 1 prior failure within 5 minutes | Medium |
| Success after repeated failures | 5 prior failures within 5 minutes | Critical |

Success-after-failure detection requires matching source IP, hostname, and username.

Severity classifications are project-specific indicators for prioritizing investigation, not standardized risk assessments.

## Backward Compatibility

The original command syntax remains supported:

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar samples/auth.log
java -jar target/cybersecurity-log-analyzer-0.1.0.jar --db-stats
java -jar target/cybersecurity-log-analyzer-0.1.0.jar --analytics
java -jar target/cybersecurity-log-analyzer-0.1.0.jar --export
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

Results assume default detection thresholds and a database containing only the included sample records.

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
| security_events | Parsed authentication events and original log messages |
| security_incidents | Detected incidents, severity, timestamps, and descriptions |
| incident_evidence | Relationships between incidents and supporting events |

The default database location is data/security.db.

Record fingerprints and unique constraints prevent identical event and incident identities from being inserted repeatedly.

## Supported Log Format

The application supports OpenSSH-style authentication logs containing ISO-8601 timestamps, IPv4 source addresses, and password or public-key authentication events.

```text
2026-11-30T10:01:12Z server01 sshd[1002]: Failed password for root from 203.0.113.42 port 52002 ssh2
```

## Architecture

```text
Command-Line Interface
          |
          v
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
Security Repository
          |
          v
SQLite Database
          |
          v
Security Analytics Service
          |
          +---- Terminal Dashboard
          |
          +---- JSON Reports
          |
          +---- CSV Reports
```

## Exit Codes

| Code | Meaning |
|---|---|
| 0 | Successful execution |
| 1 | Operational error |
| 2 | Invalid command arguments or detection configuration |

## Testing

```bash
mvn test
```

Automated tests cover:

- Application startup
- Authentication log parsing
- Event validation and file ingestion
- Threat detection and time-window boundaries
- Severity classification
- Suspicious IP aggregation
- Database persistence and duplicate prevention
- SQL parameter handling
- Transaction rollback
- Foreign key enforcement
- Incident evidence relationships
- Record fingerprinting
- Authentication analytics
- IP and account rankings
- Hourly activity aggregation
- JSON serialization
- CSV generation and field escaping
- Spreadsheet formula injection mitigation
- CLI argument validation
- Configurable detection thresholds
- Command compatibility
- Dashboard rendering
- ANSI color and plain-text output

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
- Changing detection thresholds may produce additional historical incidents.
- Events with identical identifying fields are treated as duplicates.
- SQLite databases are stored locally without application-level encryption.
- Hourly analytics include only intervals containing recorded events.
- Report exports overwrite existing files and are not transactional as a group.
- CSV formula protection mitigates common spreadsheet risks but does not guarantee safety in every spreadsheet application.
- The terminal dashboard is a point-in-time snapshot, not a continuously refreshing monitoring system.

## Security and Privacy

This project is intended for educational purposes and authorized security log analysis. Synthetic authentication logs and documentation-reserved IP addresses are used for development and testing.

Generated databases and reports are excluded from Git version control.

Reports may contain sensitive authentication information, including usernames, IP addresses, and original log messages. Store and share them appropriately.

Detected incidents indicate potentially suspicious activity and require further investigation before conclusions are drawn.