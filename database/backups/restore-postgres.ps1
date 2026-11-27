<#
.SYNOPSIS
    Restores a compressed PostgreSQL custom dump created by backup-databases.ps1.
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$DumpFile
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path $DumpFile)) {
    throw "Dump file not found: $DumpFile"
}

$envPath = Join-Path $PSScriptRoot "..\..\.env"
if (Test-Path $envPath) {
    Get-Content $envPath | ForEach-Object {
        if ($_ -match '^\s*([^#][^=]+)=(.*)$') {
            [Environment]::SetEnvironmentVariable($matches[1].Trim(), $matches[2].Trim(), "Process")
        }
    }
}

$pgUser = if ($env:POSTGRES_USER) { $env:POSTGRES_USER } else { "sentinelx_app" }
$pgDb = if ($env:POSTGRES_DB) { $env:POSTGRES_DB } else { "sentinelx" }

docker cp $DumpFile sentinelx-postgres:/tmp/restore.dump
if ($LASTEXITCODE -ne 0) { throw "Failed to copy dump file into container (exit code $LASTEXITCODE)" }
docker exec sentinelx-postgres pg_restore -U $pgUser -d $pgDb --clean --if-exists /tmp/restore.dump
$restoreExit = $LASTEXITCODE
docker exec sentinelx-postgres rm -f /tmp/restore.dump
if ($restoreExit -ne 0) { throw "pg_restore failed with exit code $restoreExit" }
Write-Host "[OK] Restored PostgreSQL database '$pgDb' from $DumpFile" -ForegroundColor Green

