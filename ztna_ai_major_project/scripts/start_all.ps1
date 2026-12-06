# ZTNA AI Major Project — Start All Services
$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
$PidDir = Join-Path $ProjectRoot ".pids"
$PidFile = Join-Path $PidDir "services.json"

if (-not (Test-Path $VenvPython)) {
    throw "Virtual environment not found at $VenvPython. Run scripts\setup.ps1 first."
}

if (-not (Test-Path (Join-Path $ProjectRoot "ai-service\models\anomaly_model.joblib"))) {
    throw "Trained ML artifacts not found. Run preprocess.py and train.py first."
}

New-Item -ItemType Directory -Force -Path $PidDir | Out-Null
$LogDir = Join-Path $ProjectRoot "logs"
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

$procs = @()

function Start-TrackedProcess($Name, $FilePath, $ArgumentList, $WorkDir) {
    $outLog = Join-Path $LogDir "$Name.out.log"
    $errLog = Join-Path $LogDir "$Name.err.log"
    $p = Start-Process -FilePath $FilePath -ArgumentList $ArgumentList -WorkingDirectory $WorkDir `
        -RedirectStandardOutput $outLog -RedirectStandardError $errLog -PassThru -WindowStyle Hidden
    Write-Host "Started $Name (PID: $($p.Id))" -ForegroundColor Cyan
    return @{ name = $Name; pid = $p.Id }
}

$procs += Start-TrackedProcess "ai-service" $VenvPython @("-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", "8000") (Join-Path $ProjectRoot "ai-service")
$procs += Start-TrackedProcess "protected-resources" "node" @("server.js") (Join-Path $ProjectRoot "protected-resources")
$procs += Start-TrackedProcess "telemetry-replay" $VenvPython @("-m", "uvicorn", "replay:app", "--host", "127.0.0.1", "--port", "8010") (Join-Path $ProjectRoot "telemetry-replay")
$procs += Start-TrackedProcess "gateway" "node" @("src\server.js") (Join-Path $ProjectRoot "gateway")
$procs += Start-TrackedProcess "employee-portal" "cmd.exe" @("/c", "npm run dev") (Join-Path $ProjectRoot "employee-portal")
$procs += Start-TrackedProcess "admin-dashboard" "cmd.exe" @("/c", "npm run dev") (Join-Path $ProjectRoot "admin-dashboard")

$procs | ConvertTo-Json | Set-Content -Path $PidFile -Encoding UTF8

# Wait for backend health checks
$HealthUrls = @(
    "http://127.0.0.1:8000/health",
    "http://127.0.0.1:4001/health",
    "http://127.0.0.1:8010/health",
    "http://127.0.0.1:5000/health"
)
foreach ($url in $HealthUrls) {
    $ok = $false
    for ($i = 0; $i -lt 25; $i++) {
        try {
            $resp = Invoke-RestMethod -Uri $url -TimeoutSec 2
            if ($resp.status -eq "ok") { $ok = $true; break }
        } catch {}
        Start-Sleep -Milliseconds 500
    }
    if ($ok) {
        Write-Host "Healthy: $url" -ForegroundColor Green
    } else {
        Write-Host "Warning: $url did not respond OK in time (check logs\)" -ForegroundColor Yellow
    }
}

Write-Host ""
Write-Host "=== Service URLs ===" -ForegroundColor Cyan
Write-Host "  Employee Portal    : http://127.0.0.1:5173"
Write-Host "  SOC Admin Dashboard: http://127.0.0.1:5174"
Write-Host "  ZTNA Gateway (PEP) : http://127.0.0.1:5000"
Write-Host "  AI Service (PDP)   : http://127.0.0.1:8000"
Write-Host "  Telemetry Replay   : http://127.0.0.1:8010"
Write-Host "  Protected Resources: http://127.0.0.1:4001 (internal only)"
