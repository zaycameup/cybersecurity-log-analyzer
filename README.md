## Quality Assurance

### Automated Tests and Code Coverage

Run the complete automated test suite and generate a JaCoCo code coverage report:

```bash
mvn clean verify
```

The HTML coverage report is generated at:

```text
target/site/jacoco/index.html
```

### End-to-End Validation

The PowerShell validation script verifies the packaged application, including log ingestion, threat detection, database persistence, duplicate prevention, analytics, dashboard rendering, report generation, error handling, configurable thresholds, and backward-compatible commands.

```powershell
powershell -ExecutionPolicy Bypass -File scripts/validate.ps1
```

Validation uses isolated databases and synthetic authentication logs.

### Performance Benchmarking

The benchmark script measures end-to-end log analysis performance using synthetic datasets of 1,000, 10,000, and 50,000 authentication events.

```powershell
powershell -ExecutionPolicy Bypass -File scripts/benchmark.ps1
```

Each dataset is processed three times using fresh SQLite databases. Results include average, minimum, and maximum execution times, along with authentication events processed per second.

Benchmark results are saved to:

```text
data/benchmarks/benchmark-results.csv
```

Performance results are hardware-dependent and include JVM startup, parsing, threat detection, database persistence, and application output processing.

Generated validation and benchmark files are excluded from version control.