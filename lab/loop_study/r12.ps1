# R12 fixed R9. Offline actions: prepare/check/freeze/blind/publish. Only run may use CUDA.
param(
    [ValidateSet("prepare","check","freeze","run","replay","blind","publish","view")]
    [string]$Action = "view",
    [string]$Out = "",
    [switch]$Resume,
    [switch]$Rebuild,
    [string]$Python = "$env:LOCALAPPDATA\Programs\Python\Python313\python.exe"
)
$ErrorActionPreference = "Stop"
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..\..")).Path
if ($Action -eq "view") {
    $page = "C:\deepseek\fwmap-qwen-r12\report\compare.html"
    if (-not (Test-Path -LiteralPath $page)) {
        $page = Join-Path $repo "experiments\archive-review\r12\compare.html"
    }
    Invoke-Item -LiteralPath $page
    return
}
$settings = @{
    PYTHONUTF8="1"
    PYTHONPATH="$repo;C:\deepseek\libs-train;C:\deepseek\libs-bnb"
    PYTHONDONTWRITEBYTECODE="1"
    HF_HUB_OFFLINE="1"
    HF_HUB_DISABLE_TELEMETRY="1"
}
$argsList = @($Action)
if ($Action -eq "replay") {
    if (-not $Out) { throw "replay requires -Out <independent output directory>" }
    $argsList += @("--out", $Out)
    if ($Resume) { $argsList += "--resume" }
    if ($Rebuild) { $argsList += "--rebuild" }
}
$previous = @{}
Push-Location -LiteralPath $repo
try {
    foreach ($k in $settings.Keys) {
        $previous[$k] = [Environment]::GetEnvironmentVariable($k,"Process")
        [Environment]::SetEnvironmentVariable($k,$settings[$k],"Process")
    }
    & $Python -B -u -m lab.loop_study.r12 @argsList
    if ($LASTEXITCODE -ne 0) { throw "R12 $Action failed ($LASTEXITCODE)" }
} finally {
    foreach ($k in $previous.Keys) {
        [Environment]::SetEnvironmentVariable($k,$previous[$k],"Process")
    }
    Pop-Location
}
