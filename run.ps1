# Sentinel one-command offline launcher (Windows PowerShell)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "Starting Sentinel backend on http://127.0.0.1:8000 ..." -ForegroundColor Cyan
$backend = Start-Process -FilePath "$Root\.venv\Scripts\python.exe" `
    -ArgumentList "-m", "uvicorn", "backend.app.main:app", "--host", "127.0.0.1", "--port", "8000" `
    -WorkingDirectory $Root -PassThru

Start-Sleep -Seconds 2

Write-Host "Starting Sentinel frontend on http://127.0.0.1:5173 ..." -ForegroundColor Cyan
$frontend = Start-Process -FilePath "npm.cmd" `
    -ArgumentList "run", "dev" `
    -WorkingDirectory "$Root\frontend" -PassThru

Write-Host ""
Write-Host "Sentinel is running!" -ForegroundColor Green
Write-Host "  UI:      http://127.0.0.1:5173"
Write-Host "  API:     http://127.0.0.1:8000/api/health"
Write-Host "  Report:  http://127.0.0.1:8000/api/report.md"
Write-Host "Press Ctrl+C to stop both servers."

try {
    Wait-Process -Id $backend.Id, $frontend.Id
} finally {
    if ($backend -and !$backend.HasExited) { Stop-Process -Id $backend.Id -Force }
    if ($frontend -and !$frontend.HasExited) { Stop-Process -Id $frontend.Id -Force }
}
