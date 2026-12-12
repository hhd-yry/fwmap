# Run from any directory. Only "train" and "evaluate" require CUDA.
param(
    [ValidateSet("view","diagnose","prepare","train","evaluate","blind","publish")]
    [string]$Action = "view",
    [string]$Python = "$env:LOCALAPPDATA\Programs\Python\Python313\python.exe"
)
$ErrorActionPreference="Stop"
$root="C:\deepseek\fwmap-qwen-r7"
$repo=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..\..")).Path
if ($Action -eq "view") {
    Invoke-Item -LiteralPath (Join-Path $root "report\compare.html")
    return
}
if (-not (Test-Path -LiteralPath $Python -PathType Leaf)) { throw "Python 3.13 needed: $Python" }
$settings=@{
    PYTHONUTF8="1"
    PYTHONPATH="$repo;C:\deepseek\libs-train;C:\deepseek\libs-bnb"
    PYTHONDONTWRITEBYTECODE="1"
    HF_HUB_OFFLINE="1"
    HF_HUB_DISABLE_TELEMETRY="1"
}
$oldSettings=@{}
function Invoke-FwmapOfflineR7Module([string]$ModuleName, [string[]]$Parameters=@()) {
    & $Python -B -u -m "lab.loop_study.$ModuleName" @Parameters
    if ($LASTEXITCODE -ne 0) {throw "R7 $ModuleName exited with code $LASTEXITCODE"}
}
Push-Location -LiteralPath $repo
try {
    foreach ($k in $settings.Keys) {
        $oldSettings[$k]=[Environment]::GetEnvironmentVariable($k,"Process")
        [Environment]::SetEnvironmentVariable($k,$settings[$k],"Process")
    }
    switch ($Action) {
        "diagnose" { Invoke-FwmapOfflineR7Module r7_replay }
        "prepare"  { Invoke-FwmapOfflineR7Module r7_data }
        "train"    { Invoke-FwmapOfflineR7Module r7_train }
        "evaluate" {
            foreach ($name in "R7","B") {
                if (Test-Path -LiteralPath "$root\STOP") { break }
                $existing=@(Get-ChildItem -LiteralPath "$root\evaluation\$name\runs" -File -Filter "*.json" -ErrorAction SilentlyContinue)
                if ($existing.Count -ne 56) { Invoke-FwmapOfflineR7Module r7_eval @($name) }
            }
        }
        "blind"    { Invoke-FwmapOfflineR7Module r7_results @("blind") }
        "publish"  { Invoke-FwmapOfflineR7Module r7_results @("publish") }
    }
} finally {
    foreach ($k in $oldSettings.Keys) {
        [Environment]::SetEnvironmentVariable($k,$oldSettings[$k],"Process")
    }
    Pop-Location
}
