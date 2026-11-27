<#
.SYNOPSIS
    Starts the SentinelX Spring Boot Control Plane with .env loaded into the process environment.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\run-backend.ps1
    powershell -ExecutionPolicy Bypass -File .\scripts\run-backend.ps1 -Port 8080
#>
param(
    [int]$Port = 0,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$MavenArgs = @()
)

$ErrorActionPreference = "Continue"
$repoRoot = Split-Path -Parent $PSScriptRoot
$envPath = Join-Path $repoRoot ".env"
$envExamplePath = Join-Path $repoRoot ".env.example"

if (-not (Test-Path $envPath)) {
    if (-not (Test-Path $envExamplePath)) {
        Write-Host "[ERROR] Neither .env nor .env.example exists in $repoRoot" -ForegroundColor Red
        exit 1
    }
    Copy-Item -Path $envExamplePath -Destination $envPath
    Write-Host "[INFO] .env was missing; copied .env.example to .env. Customize ports if defaults are occupied." -ForegroundColor Yellow
}

Get-Content $envPath | ForEach-Object {
    if ($_ -match '^\s*([^#][^=]+)=(.*)$') {
        [Environment]::SetEnvironmentVariable($matches[1].Trim(), $matches[2].Trim(), "Process")
    }
}

if ($Port -gt 0) {
    [Environment]::SetEnvironmentVariable("BACKEND_PORT", "$Port", "Process")
}

$pomPath = Join-Path $repoRoot "backend\pom.xml"
$portLabel = if ($env:BACKEND_PORT) { $env:BACKEND_PORT } else { "8080" }
Write-Host "Starting SentinelX Backend Control Plane on http://localhost:$portLabel ..." -ForegroundColor Cyan

& mvn -f $pomPath spring-boot:run "-Dspring-boot.run.jvmArguments=-Djava.net.preferIPv4Stack=true" @MavenArgs
exit $LASTEXITCODE
