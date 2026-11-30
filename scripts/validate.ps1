$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Parent $PSScriptRoot

$jar = Join-Path $projectRoot `
    "target/cybersecurity-log-analyzer-0.1.0.jar"

$sample = Join-Path $projectRoot "samples/auth.log"

$validationDirectory = Join-Path $projectRoot `
    "data/validation"

$database = Join-Path $validationDirectory "validation.db"

$reports = Join-Path $validationDirectory "reports"

if (-not (Test-Path $jar)) {
    throw "Application JAR not found."
}

if (Test-Path $validationDirectory) {
    Remove-Item $validationDirectory -Recurse -Force
}

New-Item -ItemType Directory -Force `
    -Path $validationDirectory | Out-Null

$script:passed = 0
$script:failed = 0

function Assert-Result {

    param(
        [string]$Name,
        [bool]$Condition
    )

    if ($Condition) {

        Write-Host "[PASS] $Name" -ForegroundColor Green

        $script:passed++

    } else {

        Write-Host "[FAIL] $Name" -ForegroundColor Red

        $script:failed++
    }
}

function Invoke-Analyzer {

    param(
        [string[]]$Arguments
    )

    $previousPreference = $ErrorActionPreference

    try {

        $ErrorActionPreference = "Continue"

        $output = & java -jar $jar @Arguments 2>&1

        $code = $LASTEXITCODE

        return [PSCustomObject]@{
            ExitCode = $code
            Output = ($output | Out-String)
        }

    } finally {

        $ErrorActionPreference = $previousPreference
    }
}

Write-Host ""
Write-Host "Cybersecurity Log Analyzer - End-to-End Validation"
Write-Host ("=" * 65)

# Application help

$result = Invoke-Analyzer -Arguments @("--help")

Assert-Result "Help command" (
    $result.ExitCode -eq 0 -and
    $result.Output -match "dashboard"
)

# Application version

$result = Invoke-Analyzer -Arguments @("--version")

Assert-Result "Version command" (
    $result.ExitCode -eq 0 -and
    $result.Output -match "0\.1\.0"
)

# Initial ingestion

$result = Invoke-Analyzer -Arguments @(
    "analyze", $sample, "--db", $database
)

Assert-Result "Sample log analysis" (
    $result.ExitCode -eq 0 -and
    $result.Output -match "Parsed events: 12"
)

Assert-Result "Threat detection" (
    $result.Output -match "Total incidents: 3"
)

Assert-Result "Initial database insertion" (
    $result.Output -match "New events: 12"
)

Assert-Result "Incident evidence persistence" (
    $result.Output -match "New evidence links: 10"
)

# Duplicate prevention

$result = Invoke-Analyzer -Arguments @(
    "analyze", $sample, "--db", $database
)

Assert-Result "Duplicate event prevention" (
    $result.ExitCode -eq 0 -and
    $result.Output -match "Duplicate events skipped: 12"
)

Assert-Result "Duplicate incident prevention" (
    $result.Output -match "Duplicate incidents skipped: 3"
)

# Historical statistics

$result = Invoke-Analyzer -Arguments @(
    "stats", "--db", $database
)

Assert-Result "Historical database statistics" (
    $result.ExitCode -eq 0 -and
    $result.Output -match "Stored events: 12" -and
    $result.Output -match "Stored incidents: 3"
)

# Analytics

$result = Invoke-Analyzer -Arguments @(
    "analytics", "--db", $database
)

Assert-Result "Authentication analytics" (
    $result.ExitCode -eq 0 -and
    $result.Output -match "Failure rate: 75\.00%" -and
    $result.Output -match "Success rate: 25\.00%"
)

# Dashboard

$result = Invoke-Analyzer -Arguments @(
    "dashboard", "--db", $database, "--no-color"
)

Assert-Result "Historical dashboard" (
    $result.ExitCode -eq 0 -and
    $result.Output -match "Security Operations Dashboard"
)

$escape = [string][char]27

Assert-Result "Plain-text dashboard" (
    -not $result.Output.Contains($escape)
)

$result = Invoke-Analyzer -Arguments @(
    "dashboard", "--db", $database, "--color"
)

Assert-Result "ANSI dashboard colors" (
    $result.ExitCode -eq 0 -and
    $result.Output.Contains($escape)
)

$result = Invoke-Analyzer -Arguments @(
    "analyze", $sample, "--db", $database,
    "--dashboard", "--no-color"
)

Assert-Result "Current input file dashboard" (
    $result.ExitCode -eq 0 -and
    $result.Output -match "Current Input File Dashboard"
)

# Reports

$result = Invoke-Analyzer -Arguments @(
    "export", "--db", $database, "--output", $reports
)

Assert-Result "Report export command" (
    $result.ExitCode -eq 0
)

$expectedReports = @(
    "security-summary.json",
    "security-events.csv",
    "security-incidents.csv",
    "suspicious-ips.csv",
    "account-activity.csv",
    "hourly-activity.csv"
)

foreach ($report in $expectedReports) {

    Assert-Result "Report exists: $report" (
        Test-Path (Join-Path $reports $report)
    )
}

$jsonPath = Join-Path $reports "security-summary.json"

if (Test-Path $jsonPath) {

    $json = Get-Content $jsonPath -Raw |
        ConvertFrom-Json

    Assert-Result "JSON report event count" (
        $json.totalEvents -eq 12
    )

    Assert-Result "JSON report incident count" (
        $json.totalIncidents -eq 3
    )
}

$eventsPath = Join-Path $reports "security-events.csv"

if (Test-Path $eventsPath) {

    $events = @(Import-Csv $eventsPath)

    Assert-Result "CSV event count" (
        $events.Count -eq 12
    )
}

$incidentsPath = Join-Path $reports "security-incidents.csv"

if (Test-Path $incidentsPath) {

    $incidents = @(Import-Csv $incidentsPath)

    Assert-Result "CSV incident count" (
        $incidents.Count -eq 3
    )
}

# Empty input

$emptyLog = Join-Path $validationDirectory "empty.log"

[System.IO.File]::WriteAllText($emptyLog, "")

$result = Invoke-Analyzer -Arguments @(
    "analyze", $emptyLog,
    "--db", (Join-Path $validationDirectory "empty.db")
)

Assert-Result "Empty log handling" (
    $result.ExitCode -eq 0 -and
    $result.Output -match "Parsed events: 0"
)

# Malformed input

$malformedLog = Join-Path `
    $validationDirectory "malformed.log"

Set-Content -Path $malformedLog -Value @(
    "Invalid authentication record",
    "Unsupported log format",
    "Another malformed entry"
)

$result = Invoke-Analyzer -Arguments @(
    "analyze", $malformedLog,
    "--db", (Join-Path $validationDirectory "malformed.db")
)

Assert-Result "Malformed log handling" (
    $result.ExitCode -eq 0 -and
    $result.Output -match "Skipped lines: 3"
)

# Missing file

$result = Invoke-Analyzer -Arguments @(
    "analyze",
    (Join-Path $validationDirectory "missing.log"),
    "--db", $database
)

Assert-Result "Missing file error handling" (
    $result.ExitCode -eq 1
)

# Invalid arguments

$result = Invoke-Analyzer -Arguments @("--unknown")

Assert-Result "Unknown option handling" (
    $result.ExitCode -eq 2
)

# Invalid thresholds

$result = Invoke-Analyzer -Arguments @(
    "analyze", $sample,
    "--db", $database,
    "--brute-force-threshold", "1"
)

Assert-Result "Invalid threshold handling" (
    $result.ExitCode -eq 2
)

# Custom thresholds

$result = Invoke-Analyzer -Arguments @(
    "analyze", $sample,
    "--db", (Join-Path $validationDirectory "threshold.db"),
    "--brute-force-threshold", "6",
    "--multiple-account-threshold", "4",
    "--success-after-failure-threshold", "2"
)

Assert-Result "Custom detection thresholds" (
    $result.ExitCode -eq 0 -and
    $result.Output -match "Total incidents: 0"
)

# Legacy commands

$result = Invoke-Analyzer -Arguments @(
    "--db-stats", $database
)

Assert-Result "Legacy statistics command" (
    $result.ExitCode -eq 0 -and
    $result.Output -match "Stored events: 12"
)

$result = Invoke-Analyzer -Arguments @(
    "--analytics", $database
)

Assert-Result "Legacy analytics command" (
    $result.ExitCode -eq 0
)

$result = Invoke-Analyzer -Arguments @(
    $sample, "--db", $database
)

Assert-Result "Legacy analysis command" (
    $result.ExitCode -eq 0
)

$result = Invoke-Analyzer -Arguments @(
    "--export", $reports, $database
)

Assert-Result "Legacy export command" (
    $result.ExitCode -eq 0
)

# Final results

Write-Host ""
Write-Host ("=" * 65)
Write-Host "VALIDATION SUMMARY"
Write-Host ("=" * 65)

Write-Host "Passed: $script:passed" -ForegroundColor Green

Write-Host "Failed: $script:failed" -ForegroundColor Red

Write-Host "Total:  $($script:passed + $script:failed)"

if ($script:failed -gt 0) {

    Write-Host "VALIDATION FAILED" -ForegroundColor Red

    exit 1
}

Write-Host "ALL VALIDATION CHECKS PASSED" -ForegroundColor Green

exit 0