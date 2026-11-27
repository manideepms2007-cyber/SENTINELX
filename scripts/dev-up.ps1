<#
.SYNOPSIS
    Starts requested Docker Compose profiles cleanly (optimized for 16 GB RAM hosts).
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\dev-up.ps1 -Profiles core
    powershell -ExecutionPolicy Bypass -File .\scripts\dev-up.ps1 -Profiles core,docs,graph
#>
param(
    [string[]]$Profiles = @("core")
)

$ErrorActionPreference = "Continue"
$repoRoot = Split-Path -Parent $PSScriptRoot
$envPath = Join-Path $repoRoot ".env"
$envExamplePath = Join-Path $repoRoot ".env.example"

# Ensure .env exists before Compose evaluates host ports and credentials
if (-not (Test-Path $envPath)) {
    if (-not (Test-Path $envExamplePath)) {
        Write-Host "[ERROR] Neither .env nor .env.example exists in $repoRoot" -ForegroundColor Red
        exit 1
    }
    Copy-Item -Path $envExamplePath -Destination $envPath
    Write-Host "[INFO] .env was missing; copied .env.example to .env. Customize ports if defaults are occupied." -ForegroundColor Yellow
}

# Load .env into process environment for diagnostics and Compose consistency
Get-Content $envPath | ForEach-Object {
    if ($_ -match '^\s*([^#][^=]+)=(.*)$') {
        [Environment]::SetEnvironmentVariable($matches[1].Trim(), $matches[2].Trim(), "Process")
    }
}

# Normalize comma-separated or array profile values passed via -File or -Command
$normalizedProfiles = New-Object System.Collections.Generic.List[string]
foreach ($entry in $Profiles) {
    foreach ($part in ($entry -split ',')) {
        $trimmed = $part.Trim()
        if ($trimmed -and -not $normalizedProfiles.Contains($trimmed)) {
            $normalizedProfiles.Add($trimmed)
        }
    }
}

if ($normalizedProfiles.Count -eq 0) {
    Write-Host "[ERROR] No valid Compose profile specified. Valid examples: core, docs, graph, events, lab, monitoring" -ForegroundColor Red
    exit 1
}

# Pre-flight: confirm Docker Desktop engine is reachable
docker info 1>$null 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[ERROR] Docker Desktop is not running or its Linux engine pipe is unreachable." -ForegroundColor Red
    Write-Host "        Start Docker Desktop, wait for Engine running status, then re-run this script." -ForegroundColor Yellow
    exit 1
}

$profileArgs = @()
foreach ($p in $normalizedProfiles) {
    $profileArgs += "--profile"
    $profileArgs += $p
}

Write-Host "Starting SentinelX Compose profiles: $($normalizedProfiles -join ', ')" -ForegroundColor Cyan
$composeOutput = @(& docker compose --project-directory $repoRoot @profileArgs up -d 2>&1)
$composeExit = $LASTEXITCODE
foreach ($line in $composeOutput) {
    Write-Host $line
}

if ($composeExit -ne 0) {
    $joined = ($composeOutput | Out-String)
    if ($joined -match 'port is already allocated|Bind for .* failed|address already in use') {
        Write-Host ""
        Write-Host "[ERROR] Port conflict detected while starting SentinelX containers." -ForegroundColor Red
        Write-Host "Active container host ports:" -ForegroundColor Yellow
        docker ps --format "table {{.Names}}`t{{.Ports}}"
        Write-Host ""
        Write-Host "Tip: Check $envPath and override occupied host ports (for example POSTGRES_PORT=5433, REDIS_PORT=6380, NEO4J_HTTP_PORT=7475, NEO4J_BOLT_PORT=7688, KAFKA_PORT=9093 to avoid colliding with wallet-trace-* containers)." -ForegroundColor Yellow
    } else {
        Write-Host "[ERROR] docker compose up failed with exit code $composeExit." -ForegroundColor Red
    }
    exit $composeExit
}
