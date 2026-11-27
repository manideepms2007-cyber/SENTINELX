<#
.SYNOPSIS
    Creates timestamped local backups for running SentinelX database containers.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\database\backups\backup-databases.ps1 -Target all
#>
param(
    [ValidateSet("all", "postgres", "mongodb", "redis", "neo4j")]
    [string]$Target = "all"
)

$ErrorActionPreference = "Stop"
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$backupDir = Join-Path $PSScriptRoot $timestamp
New-Item -ItemType Directory -Path $backupDir -Force | Out-Null

function Load-DotEnv {
    $envPath = Join-Path $PSScriptRoot "..\..\.env"
    if (Test-Path $envPath) {
        Get-Content $envPath | ForEach-Object {
            if ($_ -match '^\s*([^#][^=]+)=(.*)$') {
                [Environment]::SetEnvironmentVariable($matches[1].Trim(), $matches[2].Trim(), "Process")
            }
        }
    }
}

Load-DotEnv
$pgUser = if ($env:POSTGRES_USER) { $env:POSTGRES_USER } else { "sentinelx_app" }
$pgDb = if ($env:POSTGRES_DB) { $env:POSTGRES_DB } else { "sentinelx" }
$mongoUser = if ($env:MONGO_INITDB_ROOT_USERNAME) { $env:MONGO_INITDB_ROOT_USERNAME } else { "sentinelx_mongo" }
$mongoPass = if ($env:MONGO_INITDB_ROOT_PASSWORD) { $env:MONGO_INITDB_ROOT_PASSWORD } else { "sentinelx_mongo_pass" }
$redisPass = if ($env:REDIS_PASSWORD) { $env:REDIS_PASSWORD } else { "sentinelx_redis_pass" }
$neoUser = if ($env:NEO4J_USER) { $env:NEO4J_USER } else { "neo4j" }
$neoPass = if ($env:NEO4J_PASSWORD) { $env:NEO4J_PASSWORD } else { "sentinelx_neo4j_pass" }

$running = @(docker ps --format "{{.Names}}")
if ($LASTEXITCODE -ne 0) {
    throw "Failed to inspect running Docker containers."
}

function Invoke-Checked {
    param([scriptblock]$Command, [string]$ErrorMessage)
    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "$ErrorMessage (exit code $LASTEXITCODE)"
    }
}

if (($Target -in @("all", "postgres")) -and ($running -contains "sentinelx-postgres")) {
    $pgOut = Join-Path $backupDir "postgres_${pgDb}.dump"
    Invoke-Checked { docker exec sentinelx-postgres pg_dump -U $pgUser -d $pgDb -Fc -f /tmp/sentinelx_backup.dump } "pg_dump failed"
    Invoke-Checked { docker cp sentinelx-postgres:/tmp/sentinelx_backup.dump $pgOut } "docker cp pg dump failed"
    Invoke-Checked { docker exec sentinelx-postgres rm -f /tmp/sentinelx_backup.dump } "cleanup pg temp dump failed"
    Write-Host "[OK] PostgreSQL backup -> $pgOut" -ForegroundColor Green
}

if (($Target -in @("all", "mongodb")) -and ($running -contains "sentinelx-mongodb")) {
    $mongoOut = Join-Path $backupDir "mongodb_evidence.archive.gz"
    Invoke-Checked { docker exec sentinelx-mongodb mongodump --username $mongoUser --password $mongoPass --authenticationDatabase admin --archive=/tmp/mongo.archive.gz --gzip } "mongodump failed"
    Invoke-Checked { docker cp sentinelx-mongodb:/tmp/mongo.archive.gz $mongoOut } "docker cp mongo archive failed"
    Invoke-Checked { docker exec sentinelx-mongodb rm -f /tmp/mongo.archive.gz } "cleanup mongo temp archive failed"
    Write-Host "[OK] MongoDB backup -> $mongoOut" -ForegroundColor Green
}

if (($Target -in @("all", "redis")) -and ($running -contains "sentinelx-redis")) {
    $redisOut = Join-Path $backupDir "redis_dump.rdb"
    Invoke-Checked { docker exec -e REDISCLI_AUTH=$redisPass sentinelx-redis redis-cli SAVE | Out-Null } "redis SAVE failed"
    Invoke-Checked { docker cp sentinelx-redis:/data/dump.rdb $redisOut } "docker cp redis dump failed"
    Write-Host "[OK] Redis RDB snapshot -> $redisOut" -ForegroundColor Green
}

if (($Target -in @("all", "neo4j")) -and ($running -contains "sentinelx-neo4j")) {
    $neoOut = Join-Path $backupDir "neo4j_nodes_snapshot.json"
    $query = "MATCH (n) OPTIONAL MATCH (n)-[r]->(m) RETURN labels(n) AS fromLabels, properties(n) AS fromProps, type(r) AS relType, properties(r) AS relProps, labels(m) AS toLabels, properties(m) AS toProps;"
    $rawLines = @($query | docker exec -i sentinelx-neo4j cypher-shell -u $neoUser -p $neoPass --format plain --non-interactive)
    if ($LASTEXITCODE -ne 0) {
        throw "Neo4j cypher-shell export failed (exit code $LASTEXITCODE)"
    }
    $records = @($rawLines | Where-Object { $_ -and ($_ -ne 'fromLabels, fromProps, relType, relProps, toLabels, toProps') })
    [ordered]@{
        generatedAtUtc = (Get-Date).ToUniversalTime().ToString("o")
        container      = "sentinelx-neo4j"
        recordCount    = $records.Count
        records        = $records
    } | ConvertTo-Json -Depth 6 | Out-File -FilePath $neoOut -Encoding utf8
    Write-Host "[OK] Neo4j Cypher snapshot -> $neoOut ($($records.Count) records)" -ForegroundColor Green
}

Write-Host "Backup run finished in $backupDir" -ForegroundColor Cyan

