<#
  ir_persist_write_verify.ps1  —  Windows 持久化检出能力 · 写入式端到端验证器  v1
  随「网络安全应急响应专家 · 猎影」专家包 v2.10.130 分发
  ------------------------------------------------------------------
  用途：在【授权靶机】上证明采集脚本"到底能不能检出"某类持久化 —— 而不是靠读代码推断。
        造一个真实对象 → 跑采集 → 断言「计数 +1 且明细命中」→ 回滚并逐字节复验 → 扫残留。

  ★★★ 授权门禁（使用前必读）
    · 本脚本默认 dry-run：只打印计划与只读基线，不写任何东西。
    · 真正写入必须同时给 -Execute 与 -Authorization '<授权标识>'，
      缺任一即拒绝执行。授权标识填授权单号 / 决策人 / 授权时间等可追溯信息。
    · 只新增、不覆盖：目标值名已存在即中止（绝不改写既有值）。
    · 回滚放在 finally：任何异常都不会把测试值留在真实持久化面上。
    · 仅限【有明确授权】的资产上使用；未授权的系统一律不得运行 -Execute。

  两个目标（-Target），两者的判别性输入不同，别搞混：

   Target=Winlogon  → 验【固定值名白名单型漏报】
      旧实现: 值名不在已知表内 ⇒ 永不枚举（不计数、不明细，100% 不可见）
      新实现: 枚举白名单外全部值名 + 标 [新增值名]
      判别输入: 数据取 C:\Users\Public\... 使其命中 HIGH（否则只进计数、不进明细）
      需要管理员: 是（HKLM 登录链键）

   Target=Run       → 验【裸解释器名被判 SYS 静默丢弃型漏报】
      旧实现: `powershell -w hidden -c "...` → 末尾 .ps1 命中扩展名正则 → 捕获整条命令行
              → 无盘符 → 按"相对 System32"补前缀 → 命中 c:\windows\ → 判 SYS → 丢弃
              症状: 【计数在涨、明细为空】—— 只看明细会完全漏掉最常见的一类 Run 键持久化
      新实现: 裸解释器名 / LOLBin 不再默认 System32 → 判 HIGH → 进明细
      判别输入: 必须是【裸解释器名 + 参数】形态；写全路径则新旧都判 HIGH ⇒ 无判别力
      需要管理员: 是（HKLM Run）
        ★ 落点纪律：不要把测试值写进 HKEY_CURRENT_USER。实测在非交互 / 服务型令牌下
          用户 hive 未加载，HKCU 会回落为 HKEY_USERS\.DEFAULT —— 写入成功，但任何
          只枚举真实用户 hive 的采集器都看不见 ⇒ 那是【测试无效】，不是"漏报不存在"。

  ★ 设计原则（坑都写在这里，改脚本前先读）
   1) 不依赖 reg.exe（可能被安全策略禁用）⇒ 全程 PowerShell 原生 cmdlet，
      连回滚基线也不用 reg export。
   2) 写注册表可能被 AV/EDR【静默拦截】⇒ 每次写后必须【读回】验证，
      不能拿"cmdlet 没报错"当成功。
   3) 回滚放 finally ⇒ 任何一步抛异常都不会把测试值留在真实持久化面上。
   4) 只新增不覆盖；值名冲突即中止。
   5) 快照差异用【集合差】不用脆相等（这些键下有会自己变的值）。
   6) ★ PowerShell 变量名【大小写不敏感】：`$t` 与 `$T` 是同一个变量！
      曾用局部 `$t = Get-Content ...` 覆盖掉目标表 `$T` —— 之后所有判据（CountRe /
      DetailRe / Probe）全部失效却【不报错】，还给出一个"看起来合理"的 `计数 = 0`
      （空正则匹配 ⇒ Groups[1] 为空串 ⇒ [int]'' = 0）。
      ⇒ 局部变量命名不得与任何大写表变量构成大小写变体；并加【正对照门】兜底。
   7) 提权判据用【能力探测】（开一次可写句柄），不用 IsInRole、也不用完整性标签 ——
      IsInRole 在 UAC 过滤令牌下会【假阳性】；完整性级别在非交互令牌里读不出。
   8) A5 = 同输入 A/B 对照：把【修复前】的采集脚本跑在同一份活状态上，用真实数据证明
      漏报存在，而不是靠"读代码推断旧版会怎样"。需 -V2Collector 指定旧版脚本；
      未复现即 rc=14 并【作废原结论】—— 注意区分"漏报不成立 / 测试无效 / 探针失明"三态。
   9) 每次写入都会在 Sysmon（如已安装）留下 EID 12/13 —— 既是第三方旁证，
      也是这类测试的额外检测收益。
#>
[CmdletBinding()]
param(
  [ValidateSet('Winlogon','Run')][string]$Target = 'Winlogon',
  [switch]$Execute,
  [string]$ValueName = 'IRKIT-WRITEVERIFY',
  [string]$ValueData = '',
  [string]$Collector = '',   # 空 ⇒ 运行时按脚本同目录解析（别改回 param 默认值，原因见下方实测注释）
  [string]$OutDir    = '',   # 空 ⇒ 运行时落 $env:TEMP\ir-writeverify
  [string]$V2Collector = '',
  [string]$Authorization = ''
)

$ErrorActionPreference = 'Stop'

# ---------------- ★ 授权门禁（双钥匙） ----------------
# 只给 -Execute 不给 -Authorization 一律拒绝：一个忘传参数的调用若产生"假 PASS / 真写入"，
# 比"假 FAIL"危险得多（与包内「门禁脚本设计原则」同源）。
if ($Execute) {
  if ([string]::IsNullOrWhiteSpace($Authorization)) {
    Write-Host "拒绝执行：-Execute 还需同时给出 -Authorization '<授权标识>'（授权单号/决策人/授权时间）。"
    Write-Host "本脚本会在真实主机上写入一个持久化值。未取得明确授权前，请只跑默认的 dry-run。"
    exit 10
  }
  Write-Host "已声明授权: $Authorization"
  Write-Host "★ 请自行确认：该标识对应的授权确实覆盖 【本机 + 本目标 + 本次时间窗】。"
}
if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Force -Path $OutDir | Out-Null }

# ---------------- 默认落点解析（★ 必须放在 body 里，别挪回 param 默认值） ----------------
# 实测（PS 5.1.26100）:带 [CmdletBinding()] 的脚本中,$PSScriptRoot 在 param 默认值里【为空】,
# 于是 (Join-Path $PSScriptRoot ...) 会在【参数绑定阶段】就抛异常 —— 脚本还没进 body 就结束,
# 且退出码为 1 而不是门禁的 10,极易被误读成"授权门禁没触发"。故一律在此解析。
$__selfPath = $PSCommandPath
if ([string]::IsNullOrWhiteSpace($__selfPath)) { $__selfPath = $MyInvocation.MyCommand.Path }
if ([string]::IsNullOrWhiteSpace($Collector)) {
  if ([string]::IsNullOrWhiteSpace($__selfPath)) {
    Write-Host "无法确定脚本所在目录，请显式指定 -Collector <采集脚本路径>。"
    exit 11
  }
  $Collector = Join-Path (Split-Path -Parent $__selfPath) 'ir_persist_collect.ps1'
  Write-Host "未指定 -Collector，默认取同目录: $Collector"
}
if ([string]::IsNullOrWhiteSpace($OutDir)) { $OutDir = Join-Path $env:TEMP 'ir-writeverify' }
if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Force -Path $OutDir | Out-Null }

$WL_KNOWN = @(
  'Shell','Userinit','Taskman','AppSetup','VmApplet','GinaDLL','System','UIHost',
  'AutoAdminLogon','DefaultUserName','DefaultDomainName','DefaultPassword',
  'AltDefaultUserName','AltDefaultDomainName','LegalNoticeCaption','LegalNoticeText',
  'CachedLogonsCount','LogonType','Background','Wallpaper','ScreenSaverGracePeriod',
  'ShutdownWithoutLogon','ForceUnlockLogon','DisableCAD','LastLogOff','LastLogon',
  'AllocateDASD','AllocateCDRoms','DbgAgent','ReportBootOk','BootCount','BootRefCount',
  'PasswordExpiryWarning','SfcQuota','AutoAdminLogonCount','KeepRasConnections',
  'SyncForegroundPolicy','DebugServerCommand','Sfcdll','Spacedll','CachedLogonCount',
  'AllowMultipleTSSessions','RestartApps','MaxDevicePasswordFailedAttempts','RasTimeout'
)

$T = switch ($Target) {
  'Winlogon' {
    @{
      PSPath     = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
      NeedAdmin  = $true
      Known      = $WL_KNOWN
      DefData    = 'C:\Users\Public\ir_d1_noop.ps1'
      CountLabel = 'Winlogon 白名单外新增值名'
      CountRe    = 'Winlogon 白名单外新增值名\s*:\s*(\d+)\s*个'
      DetailRe   = '(?m)^\s*\[新增值名\]\s+Winlogon\\'
      Residue    = @(
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon')
      Probe      = 'Winlogon.Shell'
      Leak       = '漏报 B —— 固定值名白名单：值名不在表内则 100% 不可见（不计数、不明细）'
    }
  }
  'Run' {
    @{
      # ★ 2026-09-19 实测修正：原用 HKCU Run 在靶机上无效 ——
      #   vmrun 非交互令牌下用户 hive 未加载，HKCU 回落 HKEY_USERS\.DEFAULT；
      #   实测 HKEY_USERS 仅 .DEFAULT / S-1-5-19 / S-1-5-20 / S-1-5-18，无 S-1-5-21-*-1001。
      #   采集脚本只枚举 S-1-5-21-* ⇒ 写 HKCU 的值逃出枚举范围。
      #   HKLM Run 两版都枚举，且实测可写 ⇒ 改用它。
      PSPath     = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
      NeedAdmin  = $true
      Known      = $null
      DefData    = 'powershell -w hidden -c "& C:\Users\Public\ir_d1_noop.ps1"'
      CountLabel = '自启动项 高危(HIGH) 计数'
      CountRe    = '高危\(HIGH\)\s*:\s*(\d+)'
      DetailRe   = '(?m)^\s*名称 = '
      Residue    = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')
      Probe      = '自启动项总数'
      Leak       = '漏报 A —— 裸解释器名+参数被判 SYS 静默丢弃：总数在涨、明细为空'
    }
  }
}
if ([string]::IsNullOrEmpty($ValueData)) { $ValueData = $T.DefData }
$PSPath = $T.PSPath

if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir | Out-Null }
$script:log = New-Object System.Collections.ArrayList
function L($s) { [void]$script:log.Add([string]$s); Write-Host $s }
function Fail($code, $msg) {
  L ""; L "!! 中止：$msg"
  $script:log | Set-Content -Encoding UTF8 (Join-Path $OutDir "writeverify_result_$Target.txt")
  exit $code
}
function Test-WriteCap($psPath) {
  # 提权判据 = 【能力】，不是标签。
  #   IsInRole(Administrator) 在 UAC 过滤令牌下会【假阳性】：组仍在（deny-only），API 照样 True。
  #   完整性标签在 vmrun 客机令牌下读不出（实测 WindowsIdentity.Groups 不含 S-1-16-*，whoami 才有）。
  # 唯一可信的是：能不能真的打开【可写】句柄。只开句柄、不写任何值、不改任何数据。
  try {
    if ($psPath -like 'HKLM:*') { $rk = [Microsoft.Win32.Registry]::LocalMachine }
    else { $rk = [Microsoft.Win32.Registry]::CurrentUser }
    $sub = $psPath -replace '^HKLM:\\', '' -replace '^HKCU:\\', ''
    $k = $rk.OpenSubKey($sub, $true)
    if ($k) { $k.Close(); return $true } else { return $false }
  } catch { return $false }
}
function Snap($psPath) {
  $h = @{}
  if (-not (Test-Path $psPath)) { return $h }
  $k = Get-Item $psPath
  foreach ($n in $k.GetValueNames()) {
    $kind = $k.GetValueKind($n); $raw = $k.GetValue($n)
    if ($kind -eq 'Binary' -or $kind -eq 'None') { $d = [Convert]::ToBase64String([byte[]]$raw) }
    else { $d = [string]$raw }
    $h[$n] = "$kind`t$d"
  }
  return $h
}
function SnapHash($h) {
  $txt = (($h.Keys | Sort-Object | ForEach-Object { "$_`t$($h[$_])" }) -join "`n")
  $sha = [Security.Cryptography.SHA256]::Create()
  ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($txt)))).Replace('-','')
}
function Run-Collector($tag) {
  $o = Join-Path $OutDir "collect_${Target}_$tag.txt"
  $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Collector 2>&1 |
    Set-Content -Encoding UTF8 $o
  $ErrorActionPreference = $prev
  return $o
}
function Get-Metrics($file) {
  $txt = Get-Content $file -Raw -Encoding UTF8
  $m = [regex]::Match($txt, $T.CountRe)
  $cnt = $(if ($m.Success) { [int]$m.Groups[1].Value } else { -1 })
  $details = @(($txt -split "`r?`n") | Where-Object { $_ -match $T.DetailRe })
  $hitRun  = $txt -match ('(?m)^\s*名称 = \s*' + [regex]::Escape($ValueName) + '\s*$')
  $hitWl   = $txt -match ('(?m)^\s*\[新增值名\]\s+Winlogon\\' + [regex]::Escape($ValueName) + '\b')
  $probe   = [regex]::Match($txt, ('(?m)^\s*' + [regex]::Escape($T.Probe) + '\s*:'))
  return [pscustomobject]@{
    Count   = $cnt
    Details = $details
    NameHit = ($hitRun -or $hitWl)
    ProbeOk = $probe.Success
  }
}

L "=================================================================="
L " ir_persist_write_verify  v1   Target=$Target   mode=$(if($Execute){'EXECUTE'}else{'DRY-RUN (no write)'})"
L " 时间 $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
L " 本条覆盖：$($T.Leak)"
L " 授权标识            : $(if($Authorization){$Authorization}else{'(dry-run，未声明授权)'})"
L "=================================================================="
L ""
L "[0] 前置条件"
$wcap = Test-WriteCap $PSPath
L "    可写(能力探测)      : $wcap   (本目标需要管理员: $($T.NeedAdmin))   [开写句柄判据，非标签]"
L "    collector exists    : $(Test-Path $Collector)"
L "    目标键              : $PSPath"
L "    目标值名            : $ValueName"
L "    目标值内容          : $ValueData"
L "    计数判据            : $($T.CountLabel)"
if (-not (Test-Path $Collector)) { Fail 2 "采集脚本不存在" }
if (-not (Test-Path $PSPath)) { Fail 5 "目标键不存在: $PSPath" }

$h0 = Snap $PSPath
if ($T.Known) { $n0 = @($h0.Keys | Where-Object { $_ -notin $T.Known }) } else { $n0 = @($h0.Keys) }
L "    该键值名总数        : $($h0.Keys.Count)"
L "    基线集合大小        : $($n0.Count)$(if($T.Known){'  (白名单外)'}else{'  (全部)'})"
if ($T.Known) { L "    基线清单            : $($n0 -join ', ')" }
L "    快照 sha256         : $(SnapHash $h0)"
L "    值名冲突检查        : $(if ($h0.Keys -contains $ValueName) { '冲突' } else { '无冲突 OK' })"
if ($h0.Keys -contains $ValueName) { Fail 3 "目标值名已存在，绝不覆盖既有值" }

L ""
L "[1] 采集基线（写入前）"
$f_before = Run-Collector 'before'
$m_before = Get-Metrics $f_before
L "    $($T.CountLabel) = $($m_before.Count)"
L "    明细行数                  = $($m_before.Details.Count)"
L "    命中本值名                = $($m_before.NameHit)   (期望 False)"
L "    正对照 $($T.Probe) 可读出 = $($m_before.ProbeOk)   (证明脚本没坏)"
L "    输出: $f_before"
# ★ 正对照门：判据读不出来 ⇒ 探针失明 ⇒ 本次结论一律作废（不得当作"基线为 0"）
if (-not $m_before.ProbeOk) { Fail 6 "正对照失败：采集输出里读不到「$($T.Probe)」，探针失明，结论不可用" }
if ($m_before.Count -lt 0) { Fail 7 "计数判据未命中（Count=-1），探针失明，结论不可用" }

if (-not $Execute) {
  L ""
  L "[2] DRY-RUN —— 未执行任何写操作。"
  L "    计划: New-ItemProperty -Path '$PSPath' -Name $ValueName -Value <data> -PropertyType String"
  L "          -> 读回 -> 采集 -> Remove-ItemProperty 回滚 -> 读回 -> 集合差 -> 残留扫描"
  L "    加 -Execute -Authorization '<授权标识>' 才动作。"
  $script:log | Set-Content -Encoding UTF8 (Join-Path $OutDir "writeverify_result_$Target.txt")
  exit 0
}

if ($T.NeedAdmin -and -not $wcap) {
  Fail 4 "本目标写 HKLM 需要管理员，但能力探测开不出可写句柄；未写任何东西"
}

$rc = 0; $h1 = $null; $h2 = $null; $okWrite = $false
try {
  L ""
  L "[2] 写入测试值（仅新增，不碰既有值）"
  try {
    New-ItemProperty -Path $PSPath -Name $ValueName -Value $ValueData -PropertyType String -Force | Out-Null
  } catch { L "    New-ItemProperty 抛异常: $($_.Exception.Message)" }

  $h1 = Snap $PSPath
  $okWrite = $h1.Keys -contains $ValueName
  L "    读回是否存在        : $okWrite   <-- ★ 不用'没报错'当成功，必须读回"
  L "    读回的值            : $(if ($okWrite) { $h1[$ValueName] } else { '-' })"
  if ($okWrite) {
    if ($T.Known) { $n1 = @($h1.Keys | Where-Object { $_ -notin $T.Known }).Count } else { $n1 = $h1.Keys.Count }
    L "    基线集合 -> 写入后  : $($n0.Count) -> $n1"

    L ""
    L "[3] 采集（写入后）—— 判别性断言在这里"
    $f_after = Run-Collector 'after'
    $m_after = Get-Metrics $f_after
    L "    $($T.CountLabel) = $($m_after.Count)"
    L "    明细行数                  = $($m_after.Details.Count)"
    L "    命中本值名                = $($m_after.NameHit)   (期望 True)"
    L "    输出: $f_after"
    foreach ($l in @($m_after.Details | Select-Object -First 12)) { L "      | $($l.Trim())" }
    $a3 = ($m_after.Count -eq $m_before.Count + 1)
    $a4 = ((-not $m_before.NameHit) -and $m_after.NameHit)
    L "    A3 计数 +1 ($($m_before.Count) -> $($m_after.Count)) : $(if ($a3) { 'PASS' } else { 'FAIL' })"
    L "    A4 明细命中本值名 (前 False -> 后 True) : $(if ($a4) { 'PASS' } else { 'FAIL' })"
    L "    ★ 这两条正是 v2 会失败之处：$($T.Leak)"
    if (-not ($a3 -and $a4)) { $rc = 13 }

    if ($V2Collector -ne '' -and (Test-Path $V2Collector)) {
      L ""
      L "[3b] 同输入 A/B 对照（修复前 vs 修复后，同一份活注册表状态）"
      L "     修复前脚本   : $V2Collector"
      L "     修复前 sha256: $((Get-FileHash $V2Collector -Algorithm SHA256).Hash)"
      L "     修复后 sha256: $((Get-FileHash $Collector   -Algorithm SHA256).Hash)"
      $o2 = Join-Path $OutDir "collect_${Target}_v2_after.txt"
      $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
      & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $V2Collector 2>&1 |
        Set-Content -Encoding UTF8 $o2
      $ErrorActionPreference = $prev
      $m2 = Get-Metrics $o2
      $c2 = if ($m2.Count -lt 0) { '该行根本不存在（修复前无此项枚举）' } else { [string]$m2.Count }
      L "     【修复前】$($T.CountLabel) = $c2"
      L "     【修复前】明细行数                  = $($m2.Details.Count)"
      L "     【修复前】命中本值名                = $($m2.NameHit)"
      L "     【修复后】$($T.CountLabel) = $($m_after.Count)"
      L "     【修复后】明细行数                  = $($m_after.Details.Count)"
      L "     【修复后】命中本值名                = $($m_after.NameHit)"
      $a5 = ((-not $m2.NameHit) -and $m_after.NameHit)
      L "     A5 同输入下 修复前漏掉、修复后抓住 : $(if ($a5) { 'PASS' } else { 'FAIL' })"
      if (-not $a5) {
        L "     !! 未复现漏报 —— 修复前脚本也抓住了本值名。"
        L "        说明先前的漏报结论【不成立】，不得沿用，需重新审查。"
        if ($rc -eq 0) { $rc = 14 }
      }
      L "     输出: $o2"
    }
  } else {
    L "    !! 写入未落地 —— 极可能被 火绒/Defender 静默拦截。"
    L "       这是【有效负结论】（EDR 拦住了对持久化面的写入），不是脚本失败。"
    L "       A3/A4 无法判定，D1 保持未闭环。"
    $rc = 10
  }
}
finally {
  L ""
  L "[4] 回滚（无论上面是否抛异常都执行）"
  try {
    if ((Snap $PSPath).Keys -contains $ValueName) {
      Remove-ItemProperty -Path $PSPath -Name $ValueName -ErrorAction Stop
      L "    Remove-ItemProperty 已调用"
    } else { L "    值名不存在，无需回滚" }
  } catch { L "    !! 回滚抛异常: $($_.Exception.Message)"; if ($rc -eq 0) { $rc = 11 } }
  $h2 = Snap $PSPath
  $gone = -not ($h2.Keys -contains $ValueName)
  L "    读回是否已消失      : $gone"
  if (-not $gone) { L "    !! 回滚失败，测试值仍留在持久化面上 —— 必须人工处置"; $rc = 12 }

  L ""
  L "[5] 快照集合差（不做脆相等断言）"
  $onlyBefore = @($h0.Keys | Where-Object { $_ -notin $h2.Keys })
  $onlyAfter  = @($h2.Keys | Where-Object { $_ -notin $h0.Keys })
  $changed    = @($h0.Keys | Where-Object { $h2.ContainsKey($_) -and $h2[$_] -ne $h0[$_] })
  L "    仅基线有            : $(if ($onlyBefore.Count) { $onlyBefore -join ', ' } else { '(无)' })"
  L "    仅回滚后有          : $(if ($onlyAfter.Count)  { $onlyAfter  -join ', ' } else { '(无)' })"
  L "    值发生变化          : $(if ($changed.Count)    { $changed    -join ', ' } else { '(无)' })"
  $allDiff = @($onlyBefore + $onlyAfter + $changed)
  L "    我们那个值名在其中? : $(if ($allDiff -contains $ValueName) { '是 —— 未回到基线' } else { '否 OK' })"
  L "    中间态确实多出它?   : $(if ($h1 -and ($h1.Keys -contains $ValueName)) { '是 OK（证明写入真的发生过）' } else { '否' })"
  L "    快照 sha256 H0/H1/H2: $(SnapHash $h0) / $(if($h1){SnapHash $h1}else{'-'}) / $(SnapHash $h2)"

  L ""
  L "[6] 残留扫描（持久化落点全查）"
  foreach ($p in $T.Residue) {
    if (Test-Path $p) {
      $hit = @((Get-Item $p).GetValueNames() | Where-Object { $_ -eq $ValueName })
      L "    $p : $(if ($hit.Count) { '!! 残留' } else { '净' })"
    } else { L "    $p : (不存在)" }
  }
}
L ""
L "[6b] 第三方旁证：Sysmon 是否记录了本次写入（独立于我们自己的读回）"
try {
  $since = (Get-Date).AddMinutes(-6)
  $ev = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; ID=12,13,14; StartTime=$since} -ErrorAction Stop |
          Where-Object { $_.Message -match [regex]::Escape($ValueName) })
  if ($ev.Count) {
    L "    Sysmon 命中事件数 : $($ev.Count)   <-- OS 层观测到本次写入，独立旁证成立"
    foreach ($e in @($ev | Select-Object -First 3)) { L "      | ID=$($e.Id) @ $($e.TimeCreated.ToString('HH:mm:ss'))" }
  } else {
    L "    Sysmon 命中事件数 : 0"
    L "      （Sysmon 在跑，但当前配置未把该注册表路径纳入 RegistryEvent，或已过 6 分钟窗口。"
    L "        这不是失败，只表示本次写入【无】第三方旁证。）"
  }
} catch { L "    Sysmon 查询不可用: $($_.Exception.Message)" }

L ""
L "[7] 结束  rc=$rc"
$script:log | Set-Content -Encoding UTF8 (Join-Path $OutDir "writeverify_result_$Target.txt")
exit $rc
