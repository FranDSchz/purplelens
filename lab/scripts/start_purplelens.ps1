# Inicia el servidor FastAPI de PurpleLens (sirve API + SPA compilada en http://127.0.0.1:8080)
$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"

if (-not (Test-Path $PythonExe)) {
    Write-Host "[ERROR] No se encontro .venv en $RepoRoot. Crea el entorno con: python -m venv .venv && .\.venv\Scripts\pip install -r backend\requirements.txt" -ForegroundColor Red
    exit 1
}

Push-Location $RepoRoot
try {
    $env:PYTHONPATH = Join-Path $RepoRoot "backend"
    Write-Host "================================================================" -ForegroundColor Magenta
    Write-Host "  PurpleLens v2.0 — Purple Team & Mini-SOC Workbench" -ForegroundColor Cyan
    Write-Host "  UI + API: http://127.0.0.1:8080   |   OpenAPI: /docs" -ForegroundColor White
    Write-Host "================================================================" -ForegroundColor Magenta
    Start-Process "http://127.0.0.1:8080"
    & $PythonExe -m uvicorn purplelens.api:app --host 127.0.0.1 --port 8080
}
finally {
    Pop-Location
}
