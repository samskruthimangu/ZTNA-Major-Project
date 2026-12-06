# ZTNA AI Major Project — Safe Shutdown Script
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$PidFile = Join-Path $ProjectRoot ".pids\services.json"

if (-not (Test-Path $PidFile)) {
    Write-Host "No tracked PID file found at $PidFile." -ForegroundColor Yellow
    exit 0
}

$entries = Get-Content $PidFile -Raw | ConvertFrom-Json
foreach ($entry in $entries) {
    $proc = Get-Process -Id $entry.pid -ErrorAction SilentlyContinue
    if ($proc) {
        Stop-Process -Id $entry.pid -Force -ErrorAction SilentlyContinue
        Write-Host "Stopped $($entry.name) (PID: $($entry.pid))" -ForegroundColor Cyan
    } else {
        Write-Host "$($entry.name) (PID: $($entry.pid)) already stopped." -ForegroundColor DarkGray
    }
}

Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
Write-Host "All tracked ZTNA services stopped." -ForegroundColor Green
