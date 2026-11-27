<#
.SYNOPSIS
    Applies MongoDB validators/indexes and Neo4j constraints for running SentinelX DB containers.
#>
$ErrorActionPreference = "Stop"

$envPath = Join-Path $PSScriptRoot "..\.env"
if (Test-Path $envPath) {
    Get-Content $envPath | ForEach-Object {
        if ($_ -match '^\s*([^#][^=]+)=(.*)$') {
            [Environment]::SetEnvironmentVariable($matches[1].Trim(), $matches[2].Trim(), "Process")
        }
    }
}

$mongoUser = if ($env:MONGO_INITDB_ROOT_USERNAME) { $env:MONGO_INITDB_ROOT_USERNAME } else { "sentinelx_mongo" }
$mongoPass = if ($env:MONGO_INITDB_ROOT_PASSWORD) { $env:MONGO_INITDB_ROOT_PASSWORD } else { "sentinelx_mongo_pass" }
$mongoDb = if ($env:MONGO_DB) { $env:MONGO_DB } else { "sentinelx_evidence" }
$neoUser = if ($env:NEO4J_USER) { $env:NEO4J_USER } else { "neo4j" }
$neoPass = if ($env:NEO4J_PASSWORD) { $env:NEO4J_PASSWORD } else { "sentinelx_neo4j_pass" }

$running = @(docker ps --format "{{.Names}}")

if ($running -contains "sentinelx-mongodb") {
    Write-Host "Applying MongoDB schema validators & indexes..." -ForegroundColor Cyan
    $js = Get-Content (Join-Path $PSScriptRoot "mongodb\init-collections.js") -Raw
    $js | docker exec -i -e "MONGO_DB=$mongoDb" sentinelx-mongodb mongosh -u $mongoUser -p $mongoPass --authenticationDatabase admin --quiet
    if ($LASTEXITCODE -ne 0) { throw "MongoDB initialization failed" }
}

if ($running -contains "sentinelx-neo4j") {
    Write-Host "Waiting for Neo4j Bolt readiness & applying constraints..." -ForegroundColor Cyan
    $cypher = Get-Content (Join-Path $PSScriptRoot "neo4j\init-constraints.cypher") -Raw
    $ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        docker exec sentinelx-neo4j cypher-shell -u $neoUser -p $neoPass "RETURN 1;" 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $ready) { throw "Neo4j did not become ready in time" }
    $cypher | docker exec -i sentinelx-neo4j cypher-shell -u $neoUser -p $neoPass
    if ($LASTEXITCODE -ne 0) { throw "Neo4j initialization failed" }
}

Write-Host "[OK] Polyglot database schema initializers completed." -ForegroundColor Green

