# Restaura el laboratorio PurpleLens al estado inicial (vulnerable + logs de Suricata limpios)
$ErrorActionPreference = "Continue"
$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Push-Location $RepoRoot

try {
    Write-Host "== Deteniendo Suricata y limpiando logs en vivo (snapshots offline en data/ intactos) ==" -ForegroundColor Cyan
    docker compose stop ids 2>&1 | Out-Null
    $LogDir = Join-Path $RepoRoot "lab\suricata\logs"
    if (Test-Path $LogDir) {
        Get-ChildItem -Path $LogDir -Include "*.log","*.json" -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    }

    Write-Host "== Restaurando fc-objetivo al estado inicial ==" -ForegroundColor Cyan
    docker compose up -d --force-recreate objetivo

    Write-Host "== Reiniciando sensor Suricata sobre el nuevo fc-objetivo ==" -ForegroundColor Cyan
    docker compose up -d --force-recreate ids

    Write-Host "== Esperando 15s a que Metasploitable 2 levante servicios... ==" -ForegroundColor Yellow
    Start-Sleep -Seconds 15

    docker compose exec -T atacante verificar.sh
    Write-Host "`n[OK] PurpleLens Lab listo desde cero." -ForegroundColor Green
}
finally {
    Pop-Location
}
