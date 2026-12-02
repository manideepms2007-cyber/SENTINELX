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
. (Join-Path $PSScriptRoot "load-env.ps1")
if (-not $script:SentinelXEnvReady) {
    exit 1
}

if ($Port -gt 0) {
    [Environment]::SetEnvironmentVariable("BACKEND_PORT", "$Port", "Process")
}

$pomPath = Join-Path $repoRoot "backend\pom.xml"
$portLabel = if ($env:BACKEND_PORT) { $env:BACKEND_PORT } else { "8080" }
$pgHost = if ($env:POSTGRES_HOST) { $env:POSTGRES_HOST } else { "127.0.0.1" }
$pgPort = if ($env:POSTGRES_PORT) { [int]$env:POSTGRES_PORT } else { 5432 }

[void](Wait-SentinelXTcpPort -TargetHost $pgHost -Port $pgPort -Attempts 5 -TimeoutMs 3000)

Write-Host "Starting SentinelX Backend Control Plane on http://localhost:$portLabel ..." -ForegroundColor Cyan

& mvn -f $pomPath spring-boot:run "-Dspring-boot.run.jvmArguments=-Dcom.zaxxer.hikari.aliveBypassWindowMs=-1" @MavenArgs
exit $LASTEXITCODE
