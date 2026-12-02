<#
.SYNOPSIS
    Loads .env into the current process environment and resolves WSL2 Docker datastore hosts on Windows.
.DESCRIPTION
    Dot-source from SentinelX launchers or test shells (`. .\scripts\load-env.ps1`).
    On Windows Docker Desktop + WSL2 hosts, Windows localhost forwarding (127.0.0.1 / ::1) can stall
    or reset TCP sockets under concurrent JDBC/Python load. When containerized datastore ports are
    configured on 127.0.0.1/localhost and directly reachable on the active WSL2 VM interface, this helper
    routes POSTGRES_HOST, REDIS_HOST, MONGO_HOST, and NEO4J_HOST to that bridge IP for this process
    without mutating .env on disk.
#>

function Test-SentinelXTcpPort {
    param(
        [Parameter(Mandatory = $true)]
        [string]$TargetHost,
        [Parameter(Mandatory = $true)]
        [int]$Port,
        [int]$TimeoutMs = 500
    )

    $client = $null
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $async = $client.BeginConnect($TargetHost, $Port, $null, $null)
        if ($async.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            $client.EndConnect($async)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        if ($null -ne $client) {
            $client.Close()
        }
    }
}

function Wait-SentinelXTcpPort {
    param(
        [Parameter(Mandatory = $true)]
        [string]$TargetHost,
        [Parameter(Mandatory = $true)]
        [int]$Port,
        [int]$Attempts = 5,
        [int]$TimeoutMs = 3000
    )

    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        if (Test-SentinelXTcpPort -TargetHost $TargetHost -Port $Port -TimeoutMs $TimeoutMs) {
            return $true
        }
        if ($attempt -lt $Attempts) {
            Start-Sleep -Seconds 1
        }
    }
    return $false
}

function Resolve-SentinelXWslBridgeIp {
    if ($env:SENTINELX_DISABLE_WSL_BRIDGE -eq "true") {
        return $null
    }
    if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
        return $null
    }
    # Only query WSL if Docker Desktop / WSL relay is already active so we never cold-boot an unrelated distro.
    $dockerOrRelay = Get-Process -Name "com.docker.backend", "wslrelay" -ErrorAction SilentlyContinue
    if (-not $dockerOrRelay) {
        return $null
    }
    try {
        $raw = (& wsl.exe hostname -I 2>$null | Out-String).Trim()
        if ($LASTEXITCODE -ne 0 -or -not $raw) {
            return $null
        }
        foreach ($token in ($raw -split '\s+')) {
            if ($token -match '^\d{1,3}(\.\d{1,3}){3}$' -and $token -ne '127.0.0.1') {
                return $token
            }
        }
    } catch {
        return $null
    }
    return $null
}

function Initialize-SentinelXEnvironment {
    param(
        [string]$RepoRoot = (Split-Path -Parent $PSScriptRoot)
    )

    $envPath = Join-Path $RepoRoot ".env"
    $envExamplePath = Join-Path $RepoRoot ".env.example"

    if (-not (Test-Path $envPath)) {
        if (-not (Test-Path $envExamplePath)) {
            Write-Host "[ERROR] Neither .env nor .env.example exists in $RepoRoot" -ForegroundColor Red
            return $false
        }
        Copy-Item -Path $envExamplePath -Destination $envPath
        Write-Host "[INFO] .env was missing; copied .env.example to .env. Customize ports if defaults are occupied." -ForegroundColor Yellow
    }

    Get-Content $envPath | ForEach-Object {
        if ($_ -match '^\s*([^#][^=]+)=(.*)$') {
            [Environment]::SetEnvironmentVariable($matches[1].Trim(), $matches[2].Trim(), "Process")
        }
    }

    $wslIp = Resolve-SentinelXWslBridgeIp
    if ($wslIp) {
        $storeSpecs = @(
            @{ HostVar = "POSTGRES_HOST"; PortVar = "POSTGRES_PORT"; DefaultPort = 5432 },
            @{ HostVar = "REDIS_HOST"; PortVar = "REDIS_PORT"; DefaultPort = 6379 },
            @{ HostVar = "MONGO_HOST"; PortVar = "MONGO_PORT"; DefaultPort = 27017 },
            @{ HostVar = "NEO4J_HOST"; PortVar = "NEO4J_BOLT_PORT"; DefaultPort = 7687 }
        )
        $routedVars = New-Object System.Collections.Generic.List[string]
        foreach ($spec in $storeSpecs) {
            $currentHost = [Environment]::GetEnvironmentVariable($spec.HostVar, "Process")
            if (-not $currentHost -or $currentHost -eq "127.0.0.1" -or $currentHost -eq "localhost") {
                $rawPort = [Environment]::GetEnvironmentVariable($spec.PortVar, "Process")
                $portNum = $spec.DefaultPort
                if ($rawPort -and ($rawPort -as [int])) {
                    $portNum = [int]$rawPort
                }
                if (Test-SentinelXTcpPort -TargetHost $wslIp -Port $portNum -TimeoutMs 500) {
                    [Environment]::SetEnvironmentVariable($spec.HostVar, $wslIp, "Process")
                    $routedVars.Add("$($spec.HostVar)->${wslIp}:$portNum")
                }
            }
        }
        if ($routedVars.Count -gt 0) {
            Write-Host "[INFO] Resolved Docker datastore endpoints via WSL2 bridge: $($routedVars -join ', ')" -ForegroundColor DarkGray
        }
    }

    return $true
}

$script:SentinelXEnvReady = Initialize-SentinelXEnvironment -RepoRoot (Split-Path -Parent $PSScriptRoot)
