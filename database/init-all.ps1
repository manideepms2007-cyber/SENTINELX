<#
.SYNOPSIS
    Applies MongoDB validators/indexes and Neo4j constraints for running SentinelX DB containers.
#>
$ErrorActionPreference = "Continue"

$repoRoot = Split-Path -Parent $PSScriptRoot
$envPath = Join-Path $repoRoot ".env"
$envExamplePath = Join-Path $repoRoot ".env.example"

if (-not (Test-Path $envPath) -and (Test-Path $envExamplePath)) {
    Copy-Item -Path $envExamplePath -Destination $envPath
    Write-Host "[INFO] .env was missing; copied .env.example to .env." -ForegroundColor Yellow
}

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

docker info 1>$null 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[ERROR] Docker Desktop is not running. Start Docker Desktop before running init-all.ps1." -ForegroundColor Red
    exit 1
}

$running = @(docker ps --format "{{.Names}}")

if ($running -contains "sentinelx-mongodb") {
    Write-Host "Waiting for MongoDB readiness & applying schema validators & indexes..." -ForegroundColor Cyan
    $mongoReady = $false
    for ($i = 0; $i -lt 30; $i++) {
        docker exec sentinelx-mongodb mongosh -u $mongoUser -p $mongoPass --authenticationDatabase admin --quiet --eval "db.adminCommand('ping')" 1>$null 2>$null
        if ($LASTEXITCODE -eq 0) { $mongoReady = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $mongoReady) {
        Write-Host "[ERROR] MongoDB did not become ready in time." -ForegroundColor Red
        exit 1
    }
    $js = Get-Content (Join-Path $PSScriptRoot "mongodb\init-collections.js") -Raw
    $js | docker exec -i -e "MONGO_DB=$mongoDb" sentinelx-mongodb mongosh -u $mongoUser -p $mongoPass --authenticationDatabase admin --quiet
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[ERROR] MongoDB initialization failed (exit code $LASTEXITCODE)." -ForegroundColor Red
        exit $LASTEXITCODE
    }
}

if ($running -contains "sentinelx-neo4j") {
    Write-Host "Waiting for Neo4j Bolt readiness & applying constraints..." -ForegroundColor Cyan
    $cypher = Get-Content (Join-Path $PSScriptRoot "neo4j\init-constraints.cypher") -Raw
    $ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        docker exec sentinelx-neo4j cypher-shell -u $neoUser -p $neoPass "RETURN 1;" 1>$null 2>$null
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $ready) {
        Write-Host "[ERROR] Neo4j did not become ready in time." -ForegroundColor Red
        exit 1
    }
    $cypher | docker exec -i sentinelx-neo4j cypher-shell -u $neoUser -p $neoPass
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[ERROR] Neo4j initialization failed (exit code $LASTEXITCODE)." -ForegroundColor Red
        exit $LASTEXITCODE
    }
}

Write-Host "[OK] Polyglot database schema initializers completed." -ForegroundColor Green
