<#
.SYNOPSIS
    Starts requested Docker Compose profiles cleanly (optimized for 16 GB RAM hosts).
.EXAMPLE
    ./scripts/dev-up.ps1 -Profiles core
    ./scripts/dev-up.ps1 -Profiles core,lab
#>
param(
    [string[]]$Profiles = @("core")
)

$profileArgs = @()
foreach ($p in $Profiles) {
    $profileArgs += "--profile"
    $profileArgs += $p
}

Write-Host "Starting SentinelX Compose profiles: $($Profiles -join ', ')" -ForegroundColor Cyan
docker compose @profileArgs up -d

