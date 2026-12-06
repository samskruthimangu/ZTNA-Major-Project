# ZTNA AI Major Project — Windows PowerShell Setup Script
$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

Write-Host "=== ZTNA AI Framework Setup ===" -ForegroundColor Cyan

# 1. Check Python & Node.js
python --version
node --version
npm --version

# 2. Create .venv if missing
$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPython)) {
    Write-Host "Creating Python virtual environment (.venv)..." -ForegroundColor Yellow
    python -m venv (Join-Path $ProjectRoot ".venv")
}

# 3. Upgrade pip and install Python dependencies inside .venv
Write-Host "Installing Python dependencies inside .venv..." -ForegroundColor Cyan
& $VenvPython -m pip install --upgrade pip
& $VenvPython -m pip install -r (Join-Path $ProjectRoot "requirements.txt")

# 4. Install Node.js dependencies
$NodeDirs = @("protected-resources", "gateway", "employee-portal", "admin-dashboard")
foreach ($dir in $NodeDirs) {
    $full = Join-Path $ProjectRoot $dir
    Write-Host "Installing npm packages in $dir..." -ForegroundColor Cyan
    Push-Location $full
    npm install
    Pop-Location

    $envExample = Join-Path $full ".env.example"
    $envFile = Join-Path $full ".env"
    if ((Test-Path $envExample) -and (-not (Test-Path $envFile))) {
        Copy-Item $envExample $envFile
        Write-Host "Created $dir\.env from .env.example" -ForegroundColor Green
    }
}

Write-Host ""
Write-Host "Setup complete! Python interpreter: $VenvPython" -ForegroundColor Green
