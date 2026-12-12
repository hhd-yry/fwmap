# Fixed R9. All actions are offline. Only run may use CUDA.
param(
    [ValidateSet("check","run","rebuild","report","view")]
    [string]$Action = "view",
    [string]$Python = "$env:LOCALAPPDATA\Programs\Python\Python313\python.exe"
)
$ErrorActionPreference = "Stop"
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..\..")).Path
if ($Action -eq "view") {
    $page = "C:\deepseek\fwmap-qwen-r11\report\compare.html"
    if (-not (Test-Path -LiteralPath $page)) {
        $page = Join-Path $repo "experiments\archive-review\r11\compare.html"
    }
    Invoke-Item -LiteralPath $page
    return
}
$settings = @{
    PYTHONUTF8="1"
    PYTHONPATH="$repo;C:\deepseek\libs-train;C:\deepseek\libs-bnb"
    HF_HUB_OFFLINE="1"
    HF_HUB_DISABLE_TELEMETRY="1"
}
$previous = @{}
Push-Location -LiteralPath $repo
try {
    foreach ($k in $settings.Keys) {
        $previous[$k] = [Environment]::GetEnvironmentVariable($k,"Process")
        [Environment]::SetEnvironmentVariable($k,$settings[$k],"Process")
    }
    & $Python -B -u -m lab.loop_study.r11 $Action
    if ($LASTEXITCODE -ne 0) { throw "R11 $Action failed ($LASTEXITCODE)" }
} finally {
    foreach ($k in $previous.Keys) {
        [Environment]::SetEnvironmentVariable($k,$previous[$k],"Process")
    }
    Pop-Location
}
