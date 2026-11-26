<#
.SYNOPSIS
    Stops all SentinelX Docker Compose containers while preserving named volumes.
#>
Write-Host "Stopping SentinelX containers..." -ForegroundColor Yellow
docker compose --profile core --profile docs --profile graph --profile events --profile lab --profile monitoring down

