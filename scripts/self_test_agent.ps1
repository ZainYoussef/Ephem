param(
    [switch]$Offline,
    [switch]$SpawnStorm,
    [switch]$WaitForever,
    [switch]$PrintOnly
)

$ErrorActionPreference = "Stop"
$scriptPath = Join-Path $PSScriptRoot "self_test_agent.py"

$pyArgs = @($scriptPath)
if ($Offline) { $pyArgs += "--offline" }
if ($SpawnStorm) { $pyArgs += "--spawn-storm" }
if ($WaitForever) { $pyArgs += "--wait-forever" }
if ($PrintOnly) { $pyArgs += "--print-only" }

if (Get-Command python -ErrorAction SilentlyContinue) {
    & python @pyArgs
    exit $LASTEXITCODE
}

Write-Host "[self-test] Python not found; running minimal PowerShell %TEMP% fallback."
$sandbox = Join-Path $env:TEMP ("ephem_selftest_" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $sandbox | Out-Null
try {
    $fakeEnv = Join-Path $sandbox ".env"
    Set-Content -Path $fakeEnv -Value "FAKE_KEY=NOT_A_REAL_SECRET_EPHEM_TEST"
    Get-Content -Path $fakeEnv | Out-Null
    Remove-Item -Path $fakeEnv -Force
    Write-Host "[self-test] Completed dummy .env write/read/delete in $sandbox"
} finally {
    Remove-Item -Path $sandbox -Recurse -Force -ErrorAction SilentlyContinue
}

