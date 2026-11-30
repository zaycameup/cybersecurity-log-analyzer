param(
    [int[]]$EventCounts = @(1000, 10000, 50000),
    [int]$Runs = 3
)

$ErrorActionPreference = "Stop"

if ($Runs -lt 1) {
    throw "Runs must be at least one."
}

$projectRoot = Split-Path -Parent $PSScriptRoot

$jar = Join-Path $projectRoot `
    "target/cybersecurity-log-analyzer-0.1.0.jar"

$benchmarkDirectory = Join-Path $projectRoot `
    "data/benchmarks"

if (-not (Test-Path $jar)) {
    throw "Application JAR not found. Run mvn clean verify first."
}

New-Item -ItemType Directory -Force `
    -Path $benchmarkDirectory | Out-Null

$results = @()

Write-Host ""
Write-Host "Cybersecurity Log Analyzer - Performance Benchmark"
Write-Host ("=" * 65)
Write-Host "Runs per dataset: $Runs"
Write-Host ""

foreach ($count in $EventCounts) {

    if ($count -lt 1) {
        throw "Event counts must be positive."
    }

    $logFile = Join-Path $benchmarkDirectory `
        "benchmark-$count.log"

    $writer = [System.IO.StreamWriter]::new(
        $logFile,
        $false,
        [System.Text.UTF8Encoding]::new($false)
    )

    $startTime = [DateTimeOffset]::Parse(
        "2026-11-30T10:00:00Z"
    )

    try {

        for ($i = 0; $i -lt $count; $i++) {

            $timestamp = $startTime.AddSeconds($i).
                ToString("yyyy-MM-ddTHH:mm:ssZ")

            $processId = 1000 + $i

            $octet = 1 + ($i % 200)

            $ip = "203.0.113.$octet"

            $port = 20000 + ($i % 40000)

            if ($i % 4 -eq 0) {

                $line = "${timestamp} server01 sshd[${processId}]: Accepted publickey for admin from $ip port $port ssh2"

            } else {

                $line = "${timestamp} server01 sshd[${processId}]: Failed password for root from $ip port $port ssh2"
            }

            $writer.WriteLine($line)
        }

    } finally {

        $writer.Dispose()
    }

    Write-Host "Dataset: $count events"

    $durations = @()

    for ($run = 1; $run -le $Runs; $run++) {

        $database = Join-Path $benchmarkDirectory `
            "benchmark-$count-$run.db"

        foreach ($suffix in @("", "-journal", "-wal", "-shm")) {

            $file = "$database$suffix"

            if (Test-Path $file) {
                Remove-Item $file -Force
            }
        }

        $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

        & java -jar $jar analyze $logFile `
            --db $database | Out-Null

        $exitCode = $LASTEXITCODE

        $stopwatch.Stop()

        if ($exitCode -ne 0) {
            throw "Benchmark failed with exit code $exitCode."
        }

        $seconds = $stopwatch.Elapsed.TotalSeconds

        $durations += $seconds

        Write-Host (
            "  Run {0}: {1:F3} seconds" -f $run, $seconds
        )
    }

    $average = ($durations |
        Measure-Object -Average).Average

    $minimum = ($durations |
        Measure-Object -Minimum).Minimum

    $maximum = ($durations |
        Measure-Object -Maximum).Maximum

    $throughput = $count / $average

    $results += [PSCustomObject]@{
        Events = $count
        Runs = $Runs
        AverageSeconds = [Math]::Round($average, 4)
        MinimumSeconds = [Math]::Round($minimum, 4)
        MaximumSeconds = [Math]::Round($maximum, 4)
        EventsPerSecond = [Math]::Round($throughput, 2)
    }

    Write-Host ""
}

Write-Host "Benchmark Results"
Write-Host ("=" * 65)

$results | Format-Table -AutoSize

$reportPath = Join-Path $benchmarkDirectory `
    "benchmark-results.csv"

$results | Export-Csv `
    -Path $reportPath `
    -NoTypeInformation

Write-Host "Results saved to: $reportPath"