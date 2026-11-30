# Cybersecurity Log Analyzer

A Java-based cybersecurity application that analyzes authentication logs, identifies suspicious activity, detects potential security threats, and generates structured security incidents.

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

### Application

- Command-line log file analysis
- Authentication statistics
- Security incident summaries
- Suspicious IP reporting
- Automated JUnit testing

## Detection Rules

| Detection Rule | Default Threshold | Severity |
|---|---|---|
| Brute-force pattern | 5 failed attempts within 5 minutes | High |
| Multiple-account targeting | 3 distinct usernames within 5 minutes | Medium |
| Success after failure | 1 prior failed attempt within 5 minutes | Medium |
| Success after repeated failures | 5 prior failed attempts within 5 minutes | Critical |

Success-after-failure detection requires matching source IP, hostname, and username.

Detection thresholds are configurable through the DetectionConfig class. Command-line configuration is planned for a subsequent milestone.

Severity classifications are project-specific indicators for prioritizing investigation, not standardized risk assessments.

## Technologies

- Java 21
- Apache Maven
- JUnit 5
- Java Regular Expressions
- Java Collections Framework
- Git and GitHub
- Visual Studio Code

## Requirements

- Java Development Kit (JDK) 21
- Apache Maven 3.9 or later

## Build

```bash
mvn clean package
```

## Run

```bash
java -jar target/cybersecurity-log-analyzer-0.1.0.jar samples/auth.log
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

Suspicious IP Addresses
----------------------------------------
Total suspicious IPs: 3
```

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
Suspicious IP Summaries
```

## Testing

```bash
mvn test
```

Automated tests cover application startup, log parsing, event validation, file ingestion, threat detection, time-window boundaries, severity classification, and suspicious IP aggregation.

## Current Limitations

- IPv6 addresses are not currently supported.
- Traditional syslog timestamps are not currently supported.
- Unsupported and malformed entries are counted together as skipped lines.
- Parsed events are retained in memory during analysis.
- Detection is rule-based and does not establish malicious intent.
- Brute-force and multiple-account rules aggregate activity across hosts by source IP.
- Threshold-based incident groups reset after detection to reduce overlapping alerts within the same rule.
- Different detection rules may reference the same evidence.
- Severity classifications are heuristic and may produce false positives.

## Planned Features

- SQLite database integration
- Persistent security incident storage
- Security analytics
- CSV and JSON report generation
- Interactive terminal dashboard
- Configurable command-line options

## Security and Privacy

This project is intended for educational purposes and authorized security log analysis. Synthetic authentication logs and documentation-reserved IP addresses are used for development and testing.

Detected incidents indicate potentially suspicious activity and require further investigation before conclusions are drawn.