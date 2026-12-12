# Run from any directory. Only "train" and "evaluate" require CUDA.
param(
    [ValidateSet("view","diagnose","prepare","train","evaluate","blind","publish")]
    [string]$Action = "view",
    [ValidateSet("R7","R8","R9","R10")]
    [string]$Round = "R7",
    [string]$Python = "$env:LOCALAPPDATA\Programs\Python\Python313\python.exe"
)
$ErrorActionPreference="Stop"
$root="C:\deepseek\fwmap-qwen-"+$Round.ToLowerInvariant()
$Round=$Round.ToUpperInvariant()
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
    if ($LASTEXITCODE -ne 0) {throw "$Round $ModuleName exited with code $LASTEXITCODE"}
}
Push-Location -LiteralPath $repo
try {
    foreach ($k in $settings.Keys) {
        $oldSettings[$k]=[Environment]::GetEnvironmentVariable($k,"Process")
        [Environment]::SetEnvironmentVariable($k,$settings[$k],"Process")
    }
    switch ($Action) {
        "diagnose" {
            if ($Round -eq "R10") { Invoke-FwmapOfflineR7Module r8_audit @("--r10") }
            elseif ($Round -eq "R9") { Invoke-FwmapOfflineR7Module r8_audit @("--r9") }
            elseif ($Round -eq "R8") { Invoke-FwmapOfflineR7Module r8_audit }
            else { Invoke-FwmapOfflineR7Module r7_replay }
        }
        "prepare"  { Invoke-FwmapOfflineR7Module ($Round.ToLowerInvariant()+"_data") }
        "train"    {
            if ($Round -eq "R10") { Invoke-FwmapOfflineR7Module r10_train }
            elseif ($Round -eq "R9") { Invoke-FwmapOfflineR7Module r9_train }
            elseif ($Round -eq "R8") { Invoke-FwmapOfflineR7Module r7_train @("--r8") }
            else { Invoke-FwmapOfflineR7Module r7_train }
        }
        "evaluate" {
            $conditions=if ($Round -eq "R10") { @("R9","R10") }
                elseif ($Round -eq "R8") { @("R8","R7","B") }
                else { @($Round,"B") }
            foreach ($name in $conditions) {
                if (Test-Path -LiteralPath "$root\STOP") { break }
                $target=if ($Round -eq "R10") {80}
                    elseif ($Round -eq "R8" -and $name -eq "R7") {24}
                    else {56}
                $existing=@(Get-ChildItem -LiteralPath "$root\evaluation\$name\runs" -File -Filter "*.json" -ErrorAction SilentlyContinue)
                if ($existing.Count -ne $target) { Invoke-FwmapOfflineR7Module r7_eval @($name,"--experiment",$Round) }
            }
        }
        "blind"    { Invoke-FwmapOfflineR7Module r7_results @("blind","--experiment",$Round) }
        "publish"  {
            Invoke-FwmapOfflineR7Module r7_results @("publish","--experiment",$Round)
            if ($Round -eq "R10") { Invoke-FwmapOfflineR7Module r8_audit @("--r10") }
        }
    }
} finally {
    foreach ($k in $oldSettings.Keys) {
        [Environment]::SetEnvironmentVariable($k,$oldSettings[$k],"Process")
    }
    Pop-Location
}
