# Cybersecurity Log Analyzer

A Java-based cybersecurity log analysis application that identifies suspicious SSH authentication activity, detects potential security incidents, persists historical security data, and generates actionable security analytics and reports.

![Java](https://img.shields.io/badge/Java-21-orange)
![Maven](https://img.shields.io/badge/Maven-Build-C71A36)
![SQLite](https://img.shields.io/badge/Database-SQLite-003B57)
![Version](https://img.shields.io/badge/Version-0.1.0-blue)
![Tests](https://img.shields.io/badge/JUnit_Tests-204_Passed-brightgreen)
![Coverage](https://img.shields.io/badge/Line_Coverage-96.85%25-brightgreen)
![Validation](https://img.shields.io/badge/E2E_Checks-35_Passed-brightgreen)

## Project Overview

The Cybersecurity Log Analyzer simulates a lightweight security operations workflow by transforming raw SSH authentication logs into structured security events, identifying suspicious authentication patterns, and presenting security findings through an interactive command-line interface and terminal dashboard.

The project demonstrates practical experience in cybersecurity, Java software engineering, database management, automated testing, security analytics, and technical documentation.

## Project Highlights

| Metric | Result |
|---|---:|
| Automated JUnit tests | 204 passed |
| End-to-end validation checks | 35 passed |
| Total automated tests and validation checks | 239 |
| Reported test failures | 0 |
| Line coverage | 96.85% |
| Branch coverage | 85.42% |
| Instruction coverage | 97.18% |
| Method coverage | 98.53% |
| Class coverage | 100% |
| Threat detection rules | 3 |
| Exportable report formats | CSV and JSON |
| Generated report files | 6 |
| Relational database tables | 3 |

## Security Operations Dashboard

![Security Operations Dashboard](docs/screenshots/dashboard.png)

The terminal dashboard provides a consolidated overview of historical authentication activity, suspicious IP addresses, targeted accounts, security incidents, and severity distributions.

## Core Features

### Security Log Parsing

- Parses supported Linux SSH authentication log entries.
- Extracts timestamps, hostnames, process IDs, usernames, source IP addresses, source ports, and authentication methods.
- Identifies successful and failed authentication attempts.
- Recognizes invalid-user authentication attempts.
- Handles malformed and unsupported log entries.
- Converts raw authentication logs into structured Java security event records.

### Threat Detection Engine

- Detects repeated failed authentication attempts.
- Identifies multiple-account targeting from a single source IP address.
- Detects successful authentication following previous failed attempts.
- Supports configurable detection thresholds and time windows.
- Classifies security incidents using LOW, MEDIUM, HIGH, and CRITICAL severity levels.
- Generates suspicious IP summaries and associated incident evidence.

### Database Integration

- Uses SQLite and JDBC for persistent security data storage.
- Automatically initializes the relational database schema.
- Implements SHA-256 record fingerprints for duplicate prevention.
- Uses parameterized SQL statements.
- Supports transactional database operations and rollback.
- Enforces foreign key relationships.
- Stores relationships between security incidents and supporting authentication events.
- Provides historical security statistics and filtered repository queries.

### Security Analytics

- Calculates authentication success and failure rates.
- Tracks unique source IP addresses and usernames.
- Identifies suspicious IP activity.
- Generates incident severity and threat-type distributions.
- Ranks authentication activity by source IP address.
- Identifies frequently targeted user accounts.
- Aggregates authentication activity into UTC hourly intervals.
- Calculates historical event timestamp ranges.

### Reporting

- Generates structured JSON security summaries.
- Exports security events and incidents to CSV.
- Exports suspicious IP, account activity, and hourly activity reports.
- Supports configurable report output directories.
- Implements CSV escaping and basic spreadsheet formula-injection mitigation.

### Command-Line Interface

- Implements command-line parsing using Picocli.
- Provides dedicated analysis, dashboard, statistics, analytics, and export commands.
- Supports configurable database paths.
- Supports ANSI-colored and plain-text dashboard output.
- Provides command help, version information, and meaningful exit codes.
- Maintains backward compatibility with earlier command syntax.

## Technology Stack

| Technology | Purpose |
|---|---|
| Java 21 | Core application development |
| Maven | Dependency management and build automation |
| SQLite | Persistent relational database |
| JDBC | Database connectivity |
| SQL | Database operations and historical queries |
| Picocli | Command-line interface |
| Jackson | JSON serialization |
| JUnit 5 | Automated software testing |
| JaCoCo | Code coverage analysis |
| PowerShell | End-to-end validation and benchmarking |
| Git and GitHub | Version control and project distribution |

## System Architecture

```mermaid
flowchart TD
    A[Command-Line Interface - Picocli]
    B[SSH Authentication Logs]
    C[Log File Reader]
    D[SSH Log Parser]
    E[Structured Security Events]
    F[Threat Detection Engine]
    G[Security Incidents]
    H[Security Repository - JDBC]
    I[(SQLite Database)]
    J[Security Analytics Service]
    K[Terminal Dashboard]
    L[JSON Report]
    M[CSV Reports]

    A --> C
    B --> C
    C --> D
    D --> E
    E --> F
    F --> G
    E --> H
    G --> H
    H <--> I
    H --> J
    J --> K
    J --> L
    J --> M
```

The application separates log ingestion, parsing, threat detection, persistence, analytics, reporting, and presentation into dedicated components.

## Getting Started

### Prerequisites

- Java Development Kit 21
- Apache Maven 3.9 or newer
- Git
- PowerShell for validation and benchmarking scripts

SQLite JDBC and other Java dependencies are automatically downloaded by Maven.

### Clone the Repository

```bash
git clone https://github.com/zaycameup/cybersecurity-log-analyzer.git
cd cybersecurity-log-analyzer
```

### Build the Application

```bash
mvn clean package
```

The executable JAR is generated at:

```text
target/cybersecurity-log-analyzer-0.1.0.jar
```

### Display Available Commands

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar --help
```

### Display Application Version

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar --version
```

## Usage

### Analyze Authentication Logs

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar analyze samples/auth.log
```

### Display the Security Dashboard

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar dashboard
```

### Enable Dashboard Colors

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar dashboard --color
```

### Disable Dashboard Colors

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar dashboard --no-color
```

### Analyze Logs and Display a Dashboard

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar analyze samples/auth.log --dashboard
```

### Display Historical Database Statistics

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar stats
```

### Generate Historical Security Analytics

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar analytics
```

### Export Security Reports

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar export
```

### Specify a Custom Database

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar analyze samples/auth.log --db data/custom.db
```

### Specify a Custom Report Directory

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar export --output reports/custom
```

## Command Reference

| Command | Description |
|---|---|
| `analyze` | Parse authentication logs and detect suspicious activity |
| `dashboard` | Display historical security metrics |
| `stats` | Display historical database statistics |
| `analytics` | Generate historical security analytics |
| `export` | Export CSV and JSON security reports |
| `--help` | Display command-line help |
| `--version` | Display application version |

## Threat Detection Rules

| Detection rule | Default condition | Severity |
|---|---|---|
| Brute-force authentication pattern | Five failed attempts from the same IP within five minutes | HIGH |
| Multiple-account targeting | Three distinct usernames targeted from the same IP within five minutes | MEDIUM |
| Successful login following failure | Successful authentication after at least one qualifying failed attempt | MEDIUM |
| Escalated successful login following failure | Successful authentication after reaching the brute-force failure threshold | CRITICAL |

Successful-login correlation requires matching source IP address, hostname, and username.

Detection results represent suspicious behavioral patterns rather than definitive evidence of compromise.

### Configurable Detection Thresholds

| Option | Default | Minimum |
|---|---:|---:|
| `--brute-force-threshold` | 5 | 2 |
| `--multiple-account-threshold` | 3 | 2 |
| `--success-after-failure-threshold` | 1 | 1 |
| `--window-minutes` | 5 | 1 |

Example:

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar analyze samples/auth.log --brute-force-threshold 4 --multiple-account-threshold 3 --window-minutes 10
```

## Example Security Analysis

![Threat Detection Results](docs/screenshots/threat-detection.png)

The included synthetic authentication log produces the following results when analyzed using the default detection thresholds and a fresh database.

| Security metric | Result |
|---|---:|
| Total authentication events | 12 |
| Successfully parsed events | 12 |
| Successful authentications | 3 |
| Failed authentications | 9 |
| Invalid-user attempts | 3 |
| Authentication success rate | 25% |
| Authentication failure rate | 75% |
| Unique source IP addresses | 5 |
| Unique usernames | 6 |
| Suspicious IP addresses | 3 |
| Suspicious IP rate | 60% |
| Detected security incidents | 3 |
| HIGH severity incidents | 1 |
| MEDIUM severity incidents | 2 |
| Stored incident evidence links | 10 |

### Example Suspicious IP Activity

| Source IP | Observed behavior | Severity |
|---|---|---|
| 203.0.113.42 | Repeated failed authentication attempts | HIGH |
| 198.51.100.17 | Multiple-account targeting | MEDIUM |
| 192.0.2.30 | Successful authentication following failure | MEDIUM |

All example IP addresses belong to documentation-only address ranges.

## Database Design

The application automatically creates a SQLite database at:

```text
data/security.db
```

### Database Tables

| Table | Purpose |
|---|---|
| `security_events` | Stores structured authentication events |
| `security_incidents` | Stores detected security incidents |
| `incident_evidence` | Associates incidents with supporting security events |

### Entity Relationship Diagram

```mermaid
erDiagram
    SECURITY_EVENTS ||--o{ INCIDENT_EVIDENCE : supports
    SECURITY_INCIDENTS ||--o{ INCIDENT_EVIDENCE : contains

    SECURITY_EVENTS {
        integer id PK
        string event_key UK
        string timestamp
        string hostname
        integer process_id
        string event_type
        string authentication_method
        string username
        string source_ip
        integer source_port
        boolean invalid_user
        string raw_log
    }

    SECURITY_INCIDENTS {
        integer id PK
        string incident_key UK
        string incident_type
        string severity
        string source_ip
        string first_seen
        string last_seen
        string description
    }

    INCIDENT_EVIDENCE {
        integer incident_id PK, FK
        integer event_id PK, FK
    }
```

Duplicate event and incident fingerprints prevent identical records from being repeatedly inserted when the same authentication log is analyzed.

## Generated Security Reports

Reports are generated in the `reports/` directory by default.

| Report | Description |
|---|---|
| `security-summary.json` | Historical security analytics summary |
| `security-events.csv` | Structured authentication events |
| `security-incidents.csv` | Detected security incidents |
| `suspicious-ips.csv` | Suspicious source IP summaries |
| `account-activity.csv` | Authentication activity by username |
| `hourly-activity.csv` | Hourly authentication statistics |

Reports reflect historical data stored in the selected database. Percentage values use a scale of 0–100.

## Supported Log Format

The application supports SSH authentication records containing ISO 8601 timestamps, IPv4 source addresses, and supported password or public-key authentication events.

Example:

```text
2026-11-30T10:01:12Z server01 sshd[1002]: Failed password for root from 203.0.113.42 port 52002 ssh2
```

Unsupported or malformed records are counted as skipped entries.

## Automated Testing

The application includes 204 passing JUnit tests across 11 test suites.

| Test suite | Tests passed |
|---|---:|
| SSH Log Parser | 33 |
| Threat Detection Engine | 33 |
| Security Command | 26 |
| Security Analytics Service | 25 |
| Security Repository | 25 |
| Report Exporter | 24 |
| Dashboard Renderer | 14 |
| Security Event | 8 |
| Log File Reader | 7 |
| Record Fingerprint | 6 |
| Main Application | 3 |
| **Total** | **204** |

Run the automated tests:

```bash
mvn test
```

## Code Coverage

JaCoCo is integrated into the Maven build lifecycle.

![JaCoCo Code Coverage](docs/screenshots/code-coverage.png)

| Coverage metric | Result |
|---|---:|
| Instruction | 97.18% |
| Branch | 85.42% |
| Line | 96.85% |
| Complexity | 84.91% |
| Method | 98.53% |
| Class | 100.00% |

Generate the coverage report:

```bash
mvn clean verify
```

Open the HTML report:

```text
target/site/jacoco/index.html
```

Coverage results reflect the tested version of the application and do not guarantee the absence of defects.

## End-to-End Validation

The packaged application passed 35 end-to-end validation checks with zero failures.

![End-to-End Validation Results](docs/screenshots/validation.png)

Validation covers:

- Command help and version information
- Authentication log ingestion
- Threat detection
- Database persistence
- Duplicate prevention
- Historical analytics
- Dashboard rendering and ANSI colors
- CSV and JSON report generation
- Empty and malformed log handling
- Missing-file error handling
- Invalid command-line arguments
- Configurable detection thresholds
- Backward-compatible commands

Execute validation:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/validate.ps1
```

Validation uses isolated databases and synthetic authentication logs.

## Performance Benchmarking

The benchmark script evaluates end-to-end authentication log analysis using synthetic datasets of increasing sizes.

| Dataset | Runs |
|---|---:|
| 1,000 events | 3 |
| 10,000 events | 3 |
| 50,000 events | 3 |

Each benchmark run uses a fresh SQLite database.

The benchmark measures:

- Average execution time
- Minimum execution time
- Maximum execution time
- Authentication events processed per second

Execute the benchmark:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/benchmark.ps1
```

Benchmark results are saved to:

```text
data/benchmarks/benchmark-results.csv
```

Performance measurements include JVM startup, parsing, threat detection, database persistence, and application output processing. Results are hardware-dependent.

## Project Structure

```text
cybersecurity-log-analyzer/
├── docs/
│   └── screenshots/
├── samples/
│   └── auth.log
├── scripts/
│   ├── benchmark.ps1
│   └── validate.ps1
├── src/
│   ├── main/
│   │   └── java/com/loganalyzer/
│   │       ├── analytics/
│   │       ├── cli/
│   │       ├── dashboard/
│   │       ├── database/
│   │       ├── detection/
│   │       ├── model/
│   │       ├── parser/
│   │       ├── report/
│   │       └── Main.java
│   └── test/
│       └── java/com/loganalyzer/
├── .gitignore
├── pom.xml
└── README.md
```

## Application Exit Codes

| Exit code | Meaning |
|---|---|
| 0 | Successful execution |
| 1 | Operational error |
| 2 | Invalid arguments or detection configuration |

## Security and Privacy Considerations

- The included sample logs contain synthetic authentication activity.
- Database files, generated reports, benchmark datasets, and local environment configuration are excluded from version control.
- Database operations use parameterized SQL statements.
- Transactional persistence protects against partially completed database writes.
- SHA-256 fingerprints support duplicate record prevention.
- CSV exports include basic spreadsheet formula-injection mitigation.
- Raw authentication logs and exported reports may contain sensitive information.
- Local SQLite databases are not encrypted by the application.
- Analyze only logs that you are authorized to access.

## Known Limitations

- Supports a defined SSH authentication log format rather than every Linux authentication log format.
- IPv6 authentication records and traditional syslog timestamps are not currently supported.
- Detection is rule-based and may produce false positives or false negatives.
- Detection operates on the current input file rather than correlating events across separate imports.
- Detection windows may reset after an incident is generated.
- Identical event identities are treated as duplicate records.
- Historical incident counts may change when logs are analyzed using different detection configurations.
- Log analysis and historical analytics use in-memory collections.
- Hourly reports include intervals containing recorded activity.
- Report exports overwrite existing files and are not transactional as a group.
- The terminal dashboard is a snapshot rather than a real-time monitoring interface.
- Spreadsheet formula-injection mitigation is not a comprehensive guarantee.
- The application is not a replacement for an enterprise SIEM or professional incident investigation.

## Backward-Compatible Commands

The application also supports earlier command syntax:

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar samples/auth.log
java -jar target/cybersecurity-log-analyzer-0.1.0.jar --db-stats
java -jar target/cybersecurity-log-analyzer-0.1.0.jar --analytics
java -jar target/cybersecurity-log-analyzer-0.1.0.jar --export
```

## Skills Demonstrated

- Cybersecurity log analysis
- Security incident detection
- Authentication activity monitoring
- Java application development
- Object-oriented programming
- Modular software architecture
- Regular expressions and data parsing
- SQL and relational database design
- JDBC database integration
- Transaction management
- Data analytics and reporting
- Automated software testing
- Code coverage analysis
- Command-line application development
- Performance benchmarking
- Git version control
- Technical documentation

## Author

Developed as a professional software engineering and cybersecurity portfolio project.

GitHub: [zaycameup](https://github.com/zaycameup)

## Project Status

**Version 0.1.0 — Feature Complete**

The application has completed automated testing, code coverage analysis, and end-to-end functional validation.