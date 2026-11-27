<#
.SYNOPSIS
    Starts the SentinelX Python FastAPI worker (Security, AI, Forensics) on Windows.
.DESCRIPTION
    Loads .env into the process environment, avoids unsigned .venv\Scripts\*.exe shims via
    `python -m uvicorn`, and falls back to the signed Python 3.12 interpreter with workspace
    PYTHONPATH if Windows Smart App Control (os error 4551) blocks the venv Python shim.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\run-security-engine.ps1
#>
param(
    [string]$BindHost = "",
    [int]$Port = 0
)

$ErrorActionPreference = "Continue"
$repoRoot = Split-Path -Parent $PSScriptRoot
$envPath = Join-Path $repoRoot ".env"
$envExamplePath = Join-Path $repoRoot ".env.example"

if (-not (Test-Path $envPath)) {
    if (Test-Path $envExamplePath) {
        Copy-Item -Path $envExamplePath -Destination $envPath
        Write-Host "[INFO] .env was missing; copied .env.example to .env." -ForegroundColor Yellow
    }
}

if (Test-Path $envPath) {
    Get-Content $envPath | ForEach-Object {
        if ($_ -match '^\s*([^#][^=]+)=(.*)$') {
            [Environment]::SetEnvironmentVariable($matches[1].Trim(), $matches[2].Trim(), "Process")
        }
    }
}

function Resolve-FallbackPython312 {
    $candidates = New-Object System.Collections.Generic.List[string]
    $uvFound = (& uv python find 3.12 --no-python-downloads 2>$null | Select-Object -First 1)
    if ($uvFound) { $candidates.Add($uvFound.Trim()) }
    if ($env:LOCALAPPDATA) {
        $candidates.Add((Join-Path $env:LOCALAPPDATA "Programs\Python\Python312\python.exe"))
    }
    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path $candidate)) {
            return $candidate
        }
    }
    return $null
}

$targetHost = if ($BindHost) { $BindHost } elseif ($env:PYTHON_WORKER_HOST) { $env:PYTHON_WORKER_HOST } else { "127.0.0.1" }
$targetPort = if ($Port -gt 0) { $Port } elseif ($env:PYTHON_WORKER_PORT) { [int]$env:PYTHON_WORKER_PORT } else { 8000 }

Write-Host "Probing uv Python runtime before launching FastAPI worker on http://${targetHost}:${targetPort} ..." -ForegroundColor Cyan
$probeOutput = @(& uv run --no-sync --directory (Join-Path $repoRoot "security-engine") python -c "import uvicorn, fastapi" 2>&1)
$probeExit = $LASTEXITCODE
$probeText = ($probeOutput | Out-String)

if ($probeExit -eq 0) {
    & uv run --no-sync --directory (Join-Path $repoRoot "security-engine") python -m uvicorn sentinelx_security.app:app --host $targetHost --port $targetPort
    exit $LASTEXITCODE
}

if ($probeText -match 'os error 4551|Application Control policy has blocked') {
    Write-Host "[WARN] Windows Smart App Control blocked .venv Python shim (os error 4551)." -ForegroundColor Yellow
    Write-Host "       Falling back to signed system Python 3.12 with workspace PYTHONPATH..." -ForegroundColor Yellow
    $env:PYTHONPATH = "$(Join-Path $repoRoot 'security-engine\src');$(Join-Path $repoRoot '.venv\Lib\site-packages')"
    Push-Location (Join-Path $repoRoot "security-engine")
    try {
        $fallbackPy = Resolve-FallbackPython312
        if ($fallbackPy) {
            & $fallbackPy -m uvicorn sentinelx_security.app:app --host $targetHost --port $targetPort
            exit $LASTEXITCODE
        }
        & py -3.12 -m uvicorn sentinelx_security.app:app --host $targetHost --port $targetPort
        exit $LASTEXITCODE
    } finally {
        Pop-Location
    }
}

foreach ($line in $probeOutput) {
    Write-Host $line -ForegroundColor Red
}
Write-Host "[ERROR] Failed to start SentinelX Python worker (exit code $probeExit). Run 'uv sync --python 3.12' if dependencies are missing." -ForegroundColor Red
exit $probeExit
