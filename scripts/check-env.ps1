<#
.SYNOPSIS
    Validates local development prerequisites for SentinelX.
#>
$ErrorActionPreference = "Continue"

Write-Host "=== SentinelX Environment Verification ===" -ForegroundColor Cyan

$checks = @(
    @{ Name = "Java"; Cmd = { java -version 2>&1 } },
    @{ Name = "Maven"; Cmd = { mvn -v 2>&1 } },
    @{ Name = "Python"; Cmd = { python --version 2>&1 } },
    @{ Name = "uv"; Cmd = { uv --version 2>&1 } },
    @{ Name = "Node.js"; Cmd = { node -v 2>&1 } },
    @{ Name = "npm"; Cmd = { npm.cmd -v 2>&1 } },
    @{ Name = "Git"; Cmd = { git --version 2>&1 } },
    @{ Name = "Docker"; Cmd = { docker --version 2>&1 } },
    @{ Name = "Compose"; Cmd = { docker compose version 2>&1 } },
    @{ Name = "Nmap"; Cmd = { nmap --version 2>&1 } },
    @{ Name = "GitHub CLI"; Cmd = { gh --version 2>&1 } }
)

foreach ($item in $checks) {
    try {
        $LASTEXITCODE = 0
        $allLines = @(& $item.Cmd)
        $code = $LASTEXITCODE
        $raw = $allLines | Where-Object { $_ -and ($_ -is [string] -or $_.ToString() -notmatch '^WARNING:') } | Select-Object -First 1
        $text = if ($null -ne $raw) { $raw.ToString().Trim() } else { "" }
        if ($code -eq 0 -and $text) {
            Write-Host ("[OK]   {0,-12}: {1}" -f $item.Name, $text) -ForegroundColor Green
        } else {
            Write-Host ("[WARN] {0,-12}: {1}" -f $item.Name, ($(if ($text) { $text } else { "Unavailable" }))) -ForegroundColor Yellow
        }
    } catch {
        Write-Host ("[MISS] {0,-12}: Not found" -f $item.Name) -ForegroundColor Yellow
    }
}

Write-Host "JAVA_HOME = $env:JAVA_HOME"
