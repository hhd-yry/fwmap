<#
 动态验证一步步走：主机出 flow.json → 打包送进 VM → 来宾里跑 dyn → 取回日志。

   .\lab\dyn_walkthrough.ps1 -Rootfs <解包目录>            # 全流程
   .\lab\dyn_walkthrough.ps1 -Rootfs <解包目录> -SkipM3    # 复用已有 flow.json

 前提：VM 已在运行、qemu-mips-static 已装、data/vm.local.json 里有密码。
#>
param(
    [Parameter(Mandatory = $true)][string]$Rootfs,
    [string]$Vm = "H:\VMs\Ubuntu-IoT\Ubuntu-IoT.vmx",
    [string]$GuestUser = "ubuntu",
    [string]$Binary = "sbin/httpd",
    [string]$Out = "",
    [switch]$SkipM3
)
$ErrorActionPreference = "Stop"
$repo = Split-Path $PSScriptRoot -Parent
$py = "C:\Users\23760\AppData\Local\Programs\Python\Python313\python.exe"
$vmrun = "C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe"
if (-not $Out) { $Out = Join-Path $repo "out\dyn-walkthrough" }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$tmp = Join-Path $env:TEMP "fwmap-dyn"
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$log = Join-Path $Out "walkthrough.log"

function Say($m) { Write-Host $m; Add-Content -Path $log -Value $m -Encoding UTF8 }
Set-Content -Path $log -Value "" -Encoding UTF8

$pw = (Get-Content (Join-Path $repo "data\vm.local.json") -Encoding UTF8 | ConvertFrom-Json).password
if (-not $pw) { throw "data\vm.local.json 里没有 password" }

Say "== 第 1 步：生成 flow.json"
$flow = Join-Path $repo "out\flow-walkthrough.json"
$flowData = [IO.Path]::ChangeExtension($flow, ".flow.json")   # m3 把数据流写在这里
if ($SkipM3 -and (Test-Path $flowData)) {
    Say "复用已有 $flowData"
} else {
    & $py -m fwmap m3 (Join-Path $Rootfs ($Binary -replace "/", "\")) --flow -o $flow 2>&1 |
        Select-Object -Last 3 | ForEach-Object { Say $_ }
    if (-not (Test-Path $flowData)) { throw "flow.json 没生成：$flowData" }
}
$flow = $flowData
Say "flow.json：$((Get-Item $flow).Length) 字节"

Say ""
Say "== 第 2 步：打包（rootfs + 代码 + 入口）"
$tgz = Join-Path $tmp "rootfs.tgz"
if (Test-Path $tgz) { Remove-Item $tgz -Force }
Push-Location $Rootfs
& tar -czf $tgz . 2>$null
Pop-Location
Say "rootfs.tgz：$([math]::Round((Get-Item $tgz).Length / 1MB, 1)) MB"
$pkg = Join-Path $tmp "fwmap.tgz"
Push-Location $repo
& tar -czf $pkg --exclude "__pycache__" fwmap 2>$null
Pop-Location

Say ""
Say "== 第 3 步：送进 VM"
$pairs = @(
    @($tgz, "/tmp/fw-rootfs.tgz"),
    @($pkg, "/tmp/fwmap.tgz"),
    @($flow, "/tmp/flow.json"),
    @((Join-Path $Rootfs ($Binary -replace "/", "\")), "/tmp/httpd"),
    @((Join-Path $PSScriptRoot "dyn_guest.sh"), "/tmp/dyn_guest.sh"),
    @((Join-Path $PSScriptRoot "dyn_prep.sh"), "/tmp/dyn_prep.sh")
)
foreach ($p in $pairs) {
    & $vmrun -T ws -gu $GuestUser -gp $pw copyFileFromHostToGuest $Vm $p[0] $p[1] | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "拷不进去：$($p[0])" }
    Say "  ok $($p[1])"
}
$pwJson = Join-Path $tmp "pw.json"
[IO.File]::WriteAllText($pwJson, (@{ password = $pw } | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false)))
& $vmrun -T ws -gu $GuestUser -gp $pw copyFileFromHostToGuest $Vm $pwJson "/tmp/pw.json" | Out-Null

Say ""
Say "== 第 4-6 步：在来宾里执行"
& $vmrun -T ws -gu $GuestUser -gp $pw runProgramInGuest $Vm /bin/sh /tmp/dyn_prep.sh | Out-Null
Say "来宾退出码：$LASTEXITCODE"

$guestLog = Join-Path $Out "walkthrough-log.txt"
& $vmrun -T ws -gu $GuestUser -gp $pw copyFileFromGuestToHost $Vm "/tmp/walkthrough.log" $guestLog | Out-Null
if (Test-Path $guestLog) {
    $summary = Get-Content $guestLog -Encoding UTF8
    $summary | ForEach-Object { Write-Host $_ }
    $summary | Add-Content -Path $log -Encoding UTF8
} else {
    Say "（来宾没有产出 /tmp/walkthrough.log）"
}

Say ""
Say "结果：$Out"
