# =====================================================================
# ir_evtlog_collect.ps1   v2  (2026-09-24)
# 随「网络安全应急响应专家 · 猎影」专家包 v2.10.130 分发
# Windows 事件日志 只读采集（含 Sysmon / PowerShell / RDP / WinRM 通道）
# ---------------------------------------------------------------------
# 【为什么需要本脚本 —— 与 ir_persist_collect.ps1 互补】
#   ir_persist_collect.ps1 采的是「持久化面」（自启动 / 服务 / 计划任务 / WMI 订阅），
#   回答「有什么东西会开机自启」。但 AD 攻击、凭据滥用、横向移动的痕迹**不在注册表里**，
#   而在**事件日志**里（4768/4769/4624/7045/以及 Sysmon 的 1/3/11/19/20/21）。
#   因此事件日志采集是 Windows 应急**不可省略**的一环。
#
# 【★ 为什么必须用 wevtutil epl 导出，而不能直接拷 .evtx 文件】
#   实测（2026-09-24，Windows 10 18363）：直接 open
#   C:\Windows\System32\winevt\Logs\Application.evtx 报
#     PermissionError: [Errno 13] Permission denied
#   —— 运行中的 evtx 被系统**独占锁定**，即使管理员也不能直接读到一致快照。
#   唯一可靠路径：wevtutil epl 导出副本（实测导出物与原文件等大、可被解析）。
#
# 【★ 通道不存在的处理】
#   未装 Sysmon 的机器上，Microsoft-Windows-Sysmon/Operational **根本不存在**。
#   本脚本对「通道不存在」与「导出失败」**分别如实标注**，不混为一谈、
#   不以静默跳过冒充成功（漏报比报错危险）。
#
# 纯只读：不写配置、不改审计策略、不装组件、不清日志。只做「读取 + 导出到指定目录」。
# 函数名不用单字母（PS 别名优先级更高会覆盖自定义函数）。
#
# 【v2 修复 —— 真机实测逼出来的两条】
#  ★ F1 「文件字节数」不能判断通道里有没有事件。
#     evtx 按 64 KiB chunk 分配：实测导出成功的【空通道】也是 69,632 B /
#     1,118,208 B（Win10 18363）。v1 用 `$bytes -eq 0` 判 EMPTY，**永不成立** ——
#     结果是把「确实没事件」和「有事件」都标成 OK，摘要会骗人。
#  ★ F2 正确且廉价的判空：Get-WinEvent -Path <file> -MaxEvents 1
#     实测 131 MB 的 Sysmon 导出物仅 87 ms（原生读取，远快于逐条解析）。
#     故 v2 逐通道真实区分 OK(>=1 条) / NO-EVENTS(0 条)。
#  ★ F3 精确条数是可选项（-CountRecords）：实测代价不低
#     （Sysmon 131 MB/135,846 条 = 42 s；Security 23 MB/28,250 条 = 192 s）。
#  ★ F4 加 -LastMinutes：真实复现/验证常要「最近 N 分钟」子日窗口。
# =====================================================================

param(
  [string]$OutDir  = "",
  [int]$Days       = 7,
  [int]$LastMinutes = 0,
  [int]$ChannelTimeoutSec = 180,   # v1.5.37 单通道导出超时秒（0=不限）
  [string[]]$Channels = @(),
  [switch]$ListOnly,
  [switch]$CountRecords
)

$ErrorActionPreference = 'Continue'

$out = New-Object System.Collections.ArrayList
function Add-LineKV($k, $v) { [void]$out.Add(("{0,-30}: {1}" -f $k, $v)) }
function Add-Head($t) { [void]$out.Add(""); [void]$out.Add("===== $t =====") }
function Add-Item($s) { [void]$out.Add("    " + $s) }
function Add-Note($s) { [void]$out.Add("    <!> " + $s) }

$t0 = Get-Date
if ([string]::IsNullOrWhiteSpace($OutDir)) {
  $OutDir = Join-Path (Get-Location) ("ir_evtx_" + $env:COMPUTERNAME + "_" + $t0.ToString('yyyyMMdd_HHmmss'))
}

# ---------------------------------------------------------------------
# 默认通道集（按 AD / 主机攻击取证价值排序，不是「全部日志」）
#   全部通道可达数百个，绝大多数是 Analytic/Debug 噪音，默认不采。
# ---------------------------------------------------------------------
$defaultChannels = @(
  'Security',                                                   # 登录/Kerberos/进程/AD 对象审计 —— 核心
  'System',                                                     # 服务安装 7045、驱动、硬件
  'Application',
  'Microsoft-Windows-Sysmon/Operational',                       # ★ 进程/网络/文件/驱动/WMI（需已装 Sysmon）
  'Microsoft-Windows-PowerShell/Operational',                   # 脚本块日志 4104
  'Windows PowerShell',                                         # 引擎日志 400/403/600
  'Microsoft-Windows-TaskScheduler/Operational',                # 计划任务创建/运行
  'Microsoft-Windows-WMI-Activity/Operational',                 # WMI 持久化与远程执行
  'Microsoft-Windows-WinRM/Operational',                        # WinRM 远程命令
  'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',  # RDP 登录
  'Microsoft-Windows-Bits-Client/Operational',                  # BITS 下载
  'Microsoft-Windows-Windows Defender/Operational'              # 终端防护动作
)
if ($Channels.Count -eq 0) { $Channels = $defaultChannels }
# ★ v1.5.38：PowerShell -File 传参下 `-Channels System,Application` 会被当成一个字符串（真机实测 ChannelCount=1 → MISSING）。
#   这里兼容逗号写法：只有一个元素且含逗号时拆开。
if ($Channels.Count -eq 1 -and $Channels[0] -like '*,*') {
  $Channels = @($Channels[0] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
}

Add-Head "0 - COLLECT START"
Add-LineKV "CollectorVersion" 'v2 (wevtutil-epl / 时间窗 / 四态标注 / 条数可选) [2026-09-24]'
Add-LineKV "FixSignature"     'live-lock-exported=1; channel-missing-vs-failed=1; bytes-are-not-eventcount=1; subday-window=1'
Add-LineKV "ChannelTimeoutSec" $ChannelTimeoutSec
Add-LineKV "Host"      $env:COMPUTERNAME
Add-LineKV "LocalTime" $t0.ToString('yyyy-MM-dd HH:mm:ss')
Add-LineKV "UTC"       $t0.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
Add-LineKV "User"      ("{0}\{1}" -f $env:USERDOMAIN, $env:USERNAME)
Add-LineKV "OutDir"    $OutDir
if ($LastMinutes -gt 0) {
  Add-LineKV "Window" ("last {0} minute(s)" -f $LastMinutes)
} else {
  Add-LineKV "Window" ("last {0} day(s)" -f $Days)
}
Add-LineKV "ChannelCount" $Channels.Count

# ---------------------------------------------------------------------
# 1 - 前置检查
# ---------------------------------------------------------------------
Add-Head "1 - PRECHECK"

$wevtutilPath = Join-Path $env:SystemRoot 'System32\wevtutil.exe'
if (-not (Test-Path $wevtutilPath)) {
  Add-Note "wevtutil.exe NOT FOUND at $wevtutilPath -- cannot continue"
  $out | ForEach-Object { $_ }
  exit 2
}
Add-LineKV "wevtutil" $wevtutilPath

$isAdmin = $false
try {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $pr = New-Object Security.Principal.WindowsPrincipal($id)
  $isAdmin = $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { }
Add-LineKV "IsAdmin" $isAdmin
if (-not $isAdmin) {
  Add-Note "NOT elevated -- Security channel and some others will fail to export."
  Add-Note "Re-run from an elevated PowerShell for complete collection."
}

if (-not (Test-Path $OutDir)) {
  try { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
  catch {
    Add-Note "Cannot create OutDir: $($_.Exception.Message)"
    $out | ForEach-Object { $_ }
    exit 2
  }
}
Add-LineKV "OutDirReady" (Test-Path $OutDir)

# ---------------------------------------------------------------------
# 2 - 通道可用性探测（before export）
#   判据：wevtutil gl <channel> 退出码 0 => 通道存在
# ---------------------------------------------------------------------
Add-Head "2 - CHANNEL PROBE"
$probe = @{}
foreach ($ch in $Channels) {
  $null = & $wevtutilPath gl $ch 2>$null
  $probe[$ch] = ($LASTEXITCODE -eq 0)
  Add-Item ("{0,-62} {1}" -f $ch, $(if ($probe[$ch]) { 'PRESENT' } else { 'MISSING' }))
}

if ($ListOnly) {
  Add-Item "(ListOnly -- no export performed)"
  $out | ForEach-Object { $_ }
  exit 0
}

# ---------------------------------------------------------------------
# 3 - 逐通道导出
#   时间窗 XPath: *[System[TimeCreated[timediff(@SystemTime) <= <ms>]]]
#   /ow:true 覆盖同名文件；epl = export-log
# ---------------------------------------------------------------------
Add-Head "3 - EXPORT"
# -LastMinutes 优先（子日窗口，用于复现/验证）；否则按 -Days
if ($LastMinutes -gt 0) {
  $ms = [int64]$LastMinutes * 60 * 1000
  Add-LineKV "WindowSource" ("LastMinutes={0}" -f $LastMinutes)
} else {
  $ms = [int64]$Days * 24 * 60 * 60 * 1000
  Add-LineKV "WindowSource" ("Days={0}" -f $Days)
}
Add-LineKV "WindowMs" $ms

$results = New-Object System.Collections.ArrayList
foreach ($ch in $Channels) {
  $safe = ($ch -replace '[/\\]', '_')
  $dest = Join-Path $OutDir ($safe + ".evtx")

  if (-not $probe[$ch]) {
    [void]$results.Add([pscustomobject]@{ Channel = $ch; Status = 'MISSING'; Bytes = 0; File = '' })
    Add-Item ("{0,-62} MISSING (channel not installed -- skipped, NOT a failure)" -f $ch)
    continue
  }

  $xpath = "*[System[TimeCreated[timediff(@SystemTime) <= $ms]]]"
  $err = ''
  $timedOut = $false
  try {
    if ($ChannelTimeoutSec -gt 0) {
      # ★ v1.5.37 分通道超时：单个大通道的 wevtutil epl 可卡几十到几百秒。整脚本被外层超时杀掉会把已导出的通道一起丢掉。
      #   每个通道独立计时：超时就 Kill 并标 TIMEOUT，继续下一通道（已导出的其它通道结果照样落盘）。
      $so = Join-Path $OutDir ("_evtlog_" + $safe + ".out.tmp")
      $se = Join-Path $OutDir ("_evtlog_" + $safe + ".err.tmp")
      $argList = @('epl', ('"' + $ch + '"'), ('"' + $dest + '"'), ('"/q:' + $xpath + '"'), '/ow:true')
      $p = Start-Process -FilePath $wevtutilPath -ArgumentList $argList -PassThru -WindowStyle Hidden -RedirectStandardOutput $so -RedirectStandardError $se
      if (-not $p.WaitForExit([int]($ChannelTimeoutSec * 1000))) {
        $timedOut = $true
        try { $p.Kill() } catch {}
        $err = "TIMEOUT after ${ChannelTimeoutSec}s (channel skipped; other channels continue)"
      } elseif ($p.ExitCode -ne 0) {
        $o = @()
        if (Test-Path $se) { $o = @(Get-Content $se -ErrorAction SilentlyContinue) }
        $err = (($o | Out-String) -split "\r?\n")[0].Trim()
        if ($err.Length -gt 140) { $err = $err.Substring(0, 140) + '...' }
        if (-not $isAdmin) { $err += '   [need elevation]' }
      }
      Remove-Item $so, $se -ErrorAction SilentlyContinue
    } else {
      $o = & $wevtutilPath epl $ch $dest "/q:$xpath" /ow:true 2>&1
      if ($LASTEXITCODE -ne 0) {
        # ★ 只取首行：PowerShell 错误记录会把「所在位置 <脚本绝对路径>」等噪声一起带进来，
        #   多行拼接会把真正的失败原因冲淡（实测教训）。
        $err = (($o | Out-String) -split "\r?\n")[0].Trim()
        if ($err.Length -gt 140) { $err = $err.Substring(0, 140) + '...' }
        if (-not $isAdmin) { $err += '   [need elevation]' }
      }
    }
  } catch {
    $err = $_.Exception.Message
  }

  $bytes = 0
  if (Test-Path $dest) { $bytes = (Get-Item $dest).Length }

  # ★ F2：真实判空 —— 用原生读取试取 1 条（实测 87 ms / 131 MB），
  #   不再看字节数（F1：空通道也有 64 KiB 级的文件）。
  $nrec = -1
  if ((Test-Path $dest) -and $bytes -gt 0 -and (-not $timedOut)) {
    try {
      $nrec = @(Get-WinEvent -Path $dest -MaxEvents 1 -ErrorAction Stop).Count
      if ($CountRecords) { $nrec = @(Get-WinEvent -Path $dest -ErrorAction Stop).Count }
    } catch { $nrec = 0 }   # 打开成功但无记录时原生接口会抛异常，视作 0 条
  }

  if ($timedOut) {
    [void]$results.Add([pscustomobject]@{ Channel = $ch; Status = 'TIMEOUT'; Bytes = $bytes; Records = -1; File = $dest })
    Add-Item ("{0,-62} TIMEOUT after {1}s -- partial file kept; other channels continue" -f $ch, $ChannelTimeoutSec)
  } elseif ($err -ne '') {
    [void]$results.Add([pscustomobject]@{ Channel = $ch; Status = 'FAILED'; Bytes = $bytes; Records = -1; File = $dest })
    Add-Item ("{0,-62} FAILED  {1}" -f $ch, $err)
  } elseif ($nrec -eq 0) {
    [void]$results.Add([pscustomobject]@{ Channel = $ch; Status = 'NO-EVENTS'; Bytes = $bytes; Records = 0; File = $dest })
    Add-Item ("{0,-62} NO-EVENTS (channel present, 0 events in window)  {1,12:N0} B" -f $ch, $bytes)
  } else {
    # -CountRecords 关闭时 $nrec 只是「探到 1 条」，不能当成真实条数写进清单
    # （否则 135,846 条的 Sysmon 会在清单里显示成 1）。用 -1 表示「未计数」。
    if ($CountRecords) { $rtxt = "$nrec"; $rrec = $nrec } else { $rtxt = '>=1'; $rrec = -1 }
    [void]$results.Add([pscustomobject]@{ Channel = $ch; Status = 'OK'; Bytes = $bytes; Records = $rrec; File = $dest })
    Add-Item ("{0,-62} OK  {1,12:N0} B  records={2}" -f $ch, $bytes, $rtxt)
  }
}

# ---------------------------------------------------------------------
# 4 - 产物清单 + sha256（证据完整性）
# ---------------------------------------------------------------------
Add-Head "4 - ARTIFACTS"
$manifestPath = Join-Path $OutDir "_evtlog_manifest.txt"
$mlines = New-Object System.Collections.ArrayList
[void]$mlines.Add("# ir_evtlog_collect.ps1 v1 manifest")
[void]$mlines.Add("# host=$env:COMPUTERNAME  utc=$($t0.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'))  days=$Days")
[void]$mlines.Add("# status`tbytes`trecords(-1=not counted)`tsha256`tchannel")
foreach ($r in $results) {
  if ($r.Status -eq 'OK') {
    $h = (Get-FileHash -Path $r.File -Algorithm SHA256).Hash.ToLower()
    [void]$mlines.Add(("{0}`t{1}`t{2}`t{3}`t{4}" -f $r.Status, $r.Bytes, $r.Records, $h, $r.Channel))
    Add-Item ("{0,-62} sha256={1}" -f (Split-Path $r.File -Leaf), $h.Substring(0, 16))
  } else {
    [void]$mlines.Add(("{0}`t{1}`t{2}`t{3}`t{4}" -f $r.Status, $r.Bytes, $r.Records, '-', $r.Channel))
  }
}
try {
  $mlines -join "`r`n" | Set-Content -Path $manifestPath -Encoding UTF8
  Add-LineKV "Manifest" $manifestPath
} catch {
  Add-Note "manifest write failed: $($_.Exception.Message)"
}

# ---------------------------------------------------------------------
# 5 - 摘要（三态分开计数，禁止把 MISSING 并进 FAILED）
# ---------------------------------------------------------------------
Add-Head "5 - SUMMARY"
# ★ PS 5.1 陷阱：Where-Object 命中【单个】对象时不会包成数组，.Count 返回 $null，
#   摘要会显示成空值 —— 「明明有 1 个 MISSING 却打印空白」。一律用 @() 强制数组。
#   （实测 2026-09-24：修复前 MISSING/FAILED 两行均为空白）
$nOk      = @($results | Where-Object { $_.Status -eq 'OK' }).Count
$nNoEv    = @($results | Where-Object { $_.Status -eq 'NO-EVENTS' }).Count
$nMissing = @($results | Where-Object { $_.Status -eq 'MISSING' }).Count
$nFailed  = @($results | Where-Object { $_.Status -eq 'FAILED' }).Count
$nTimeout = @($results | Where-Object { $_.Status -eq 'TIMEOUT' }).Count
$totalB   = ($results | Measure-Object -Property Bytes -Sum).Sum
Add-LineKV "OK"        $nOk
Add-LineKV "NO-EVENTS" $nNoEv
Add-LineKV "MISSING"   $nMissing
Add-LineKV "FAILED"    $nFailed
Add-LineKV "TIMEOUT"   $nTimeout
Add-LineKV "TotalBytes" ("{0:N0}" -f $totalB)
Add-LineKV "ElapsedSec" ([math]::Round(((Get-Date) - $t0).TotalSeconds, 1))

if ($nNoEv -gt 0) {
  Add-Note "NO-EVENTS = channel exists and export succeeded, but contains 0 events in the window."
  Add-Note "            (This is a REAL 'nothing here' answer -- v1 could not produce it: it keyed on file bytes.)"
}
if ($nMissing -gt 0) {
  Add-Note "MISSING = channel not present on this host (e.g. Sysmon not installed). Expected, not an error."
}
if ($nFailed -gt 0) {
  Add-Note "FAILED = channel present but export failed (usually privileges). Re-run elevated."
}
if ($nTimeout -gt 0) {
  Add-Note "TIMEOUT = channel export exceeded -ChannelTimeoutSec ($ChannelTimeoutSec s) -- channel skipped, other channels continued."
  Add-Note "          Re-run that channel alone: -Channels <name> -ChannelTimeoutSec 0 (or larger) with a smaller -Days."
}
if (-not $CountRecords) {
  Add-Note "records shown as '>=1' -- add -CountRecords for exact counts (measured cost: ~42 s for a 131 MB Sysmon export; ~192 s for a 23 MB Security export)."
}
Add-Item "Next: parse locally with the kit's evtx parser, then apply the triage matrix."
Write-Host "★ 交付前必跑（全场景通用）：python scripts/delivery_gate.py <现场证据目录>" -ForegroundColor Cyan
Write-Host "  → 内部真调 report_gate.py 并写 gate_result.json；退 0 才允许交付。" -ForegroundColor Cyan
Write-Host "  → 缺攻击链图先跑：python scripts/attack_path_diagram.py spec.json --out <报告同名>.svg" -ForegroundColor Cyan
Add-Item "(The exported .evtx are locked-free copies -- safe to carry off-host on removable media.)"

$out | ForEach-Object { $_ }
exit 0
