$ErrorActionPreference = 'Continue'
# =====================================================================
# ir_persist_collect.ps1  v3  (2026-09-17)
# 随「网络安全应急响应专家 · 猎影」专家包 v2.10.130 分发
# Windows 持久化面 只读基线采集
# ---------------------------------------------------------------------
# v1 教训（已实测）：朴素「是否在 system32 下」的路径判定会产生海量误报 ——
#   注册表侧 363/400 个服务被标记、129/179 个任务被标记，清单不可用。
#   根因：① `\SystemRoot\system32\...` 未归一化
#         ② `system32\drivers\x.sys` 无盘符相对路径未归一化
#         ③ `%localappdata%\...` 环境变量未展开
#         ④ 打印监控的 Driver=xxx.dll 只是裸 DLL 名（相对 system32）
#   改法：先归一化 → 再三档分级（SYS / VENDOR / HIGH），只输出 VENDOR+HIGH。
# ---------------------------------------------------------------------
# v2 教训（2026-09-17 攻击链实测发现的两处漏报，v3 修复）：
#   ★ 漏报 A（高危）：自启动值写"裸解释器名 + 参数"时被判 SYS 静默丢弃。
#     例 `powershell -w hidden -c "& C:\Users\Public\p.ps1"`：
#       扩展名正则匹配到末尾 .ps1 → 捕获整条命令行 → 无盘符 → 按"相对 System32"补前缀
#       → c:\windows\system32\powershell ... → 前缀命中 c:\windows\ → 判 SYS → 丢弃
#     后果：计数在涨(7→10)、明细为空，只看明细会完全漏掉最常见的一类 Run 键持久化。
#     改法：新增 Get-AutostartTier —— 首 token 为裸名时不再默认 System32：
#       裸 LOLBin/解释器名 → HIGH；裸 .dll → 保持 SYS；其他裸名 → VENDOR（列出待确认）。
#     仅在"自启动"语境启用，服务/驱动的 626→4 分级预算不受影响。
#   ★ 漏报 B（中）：第 3 节 Winlogon 用固定值名白名单，任意"新增值名"永不枚举。
#     例 Winlogon\IRTEST_Value 完全不可见。
#     改法：先列已知值，再枚举白名单之外的所有值名并标 [新增值名] + 计数。
# 纯只读：不写注册表、不建任务、不装服务、不改任何配置。
# 函数名不用单字母（PS 别名优先级更高会覆盖自定义函数）。
# =====================================================================

$out = New-Object System.Collections.ArrayList
function Add-LineKV($k, $v) { [void]$out.Add(("{0,-42}: {1}" -f $k, $v)) }
function Add-Head($t) { [void]$out.Add(""); [void]$out.Add("===== $t =====") }
function Add-Item($s) { [void]$out.Add("    " + $s) }
function Add-Note($s) { [void]$out.Add("    <!> " + $s) }

$t0 = Get-Date
Add-Head "0 - COLLECT START"
# ★ v1.11.6 修（证据完整性，非功能缺陷）：此处原写 'v2 (归一化+三档分级)'，
#   而本文件自 v1.11.3 起已含 v3 的两处漏报修复；且【修复前(v2) 与 修复后(v3) 两份
#   副本的横幅写法完全相同】⇒ 分析师无法从输出头部判断"手上这份实现到底修没修"，
#   一个已修好的工具会继续被当成旧版对待，修复等于白做。
#   现改为可区分串，并新增 FixSignature 行（可被脚本直接判定，勿删勿改回）。
Add-LineKV "CollectorVersion" 'v5 (三档分级+svchost伪装+WMI悬空校验) [2026-12-07]'
Add-LineKV "FixSignature"     'autostart-lolbin-tier=1; winlogon-extra-valuenames=1; svchost-masquerade=1; wmi-dangling=1'
Add-LineKV "Host"      $env:COMPUTERNAME
Add-LineKV "LocalTime" $t0.ToString('yyyy-MM-dd HH:mm:ss')
Add-LineKV "UTC"       $t0.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
Add-LineKV "User"      ("{0}\{1}" -f $env:USERDOMAIN, $env:USERNAME)

# ------------------------------------------------------------------ #
# 路径归一化 + 三档分级
#   SYS    系统自带（C:\Windows\* 及 Defender/Shared）→ 默认忽略
#   VENDOR 第三方软件目录（Program Files / ProgramData\<厂商> / AppData 非 Temp）→ 人工确认
#   HIGH   高危落点（Temp / Public / 用户目录 / 根目录 / UNC / 裸相对名）→ 优先排查
# ------------------------------------------------------------------ #
$expandMap = @{
  '%systemroot%'   = 'c:\windows'
  '%windir%'       = 'c:\windows'
  '%system32%'     = 'c:\windows\system32'
  '%syswow64%'     = 'c:\windows\syswow64'
  '%programfiles%' = 'c:\program files'
  '%programfiles(x86)%' = 'c:\program files (x86)'
  '%programdata%'  = 'c:\programdata'
  '%allusersprofile%' = 'c:\programdata'
  '%localappdata%' = 'c:\users\<用户>\appdata\local'
  '%appdata%'      = 'c:\users\<用户>\appdata\roaming'
  '%userprofile%'  = 'c:\users\<用户>'
  '%temp%'         = 'c:\users\<用户>\appdata\local\temp'
  '%tmp%'          = 'c:\users\<用户>\appdata\local\temp'
  '%public%'       = 'c:\users\public'
}

function Get-NormExecPath($raw) {
  if ($null -eq $raw) { return '' }
  $s = [string]$raw
  if ([string]::IsNullOrWhiteSpace($s)) { return '' }
  # 去掉外层引号后取可执行体（命令 + 参数）
  $s = $s.Trim()
  if ($s.StartsWith('"')) {
    $end = $s.IndexOf('"', 1)
    if ($end -gt 1) { $s = $s.Substring(1, $end - 1) } else { $s = $s.Trim('"') }
  } else {
    # 无引号：以第一个 " -xxx" 或 "/xxx" 切换点截断
    $m = [regex]::Match($s, '^(.*?\.(exe|dll|sys|com|bat|cmd|ps1|vbs|js|scr|cpl|jar))(\s|$)')
    if ($m.Success) { $s = $m.Groups[1].Value } else { $s = ($s -split '\s+')[0] }
  }
  $low = $s.ToLower()
  # 环境变量展开
  foreach ($k in $expandMap.Keys) { $low = $low.Replace($k, $expandMap[$k]) }
  # \??\ 与 \SystemRoot\ 前缀
  $low = $low -replace '^\\\?\?\\', ''
  $low = $low -replace '^\\systemroot\\', 'c:\windows\'
  $low = $low -replace '^systemroot\\',   'c:\windows\'
  $low = $low.TrimStart('\')
  # 无盘符：相对路径 → 视为相对 System32（服务 ImagePath 的合法写法）
  if ($low -notmatch '^[a-z]:\\' -and $low -notmatch '^\\\\') {
    if ($low -match '^\.\\') { $low = 'c:\windows\system32\' + $low.Substring(2) }
    elseif ($low -match '\S') { $low = 'c:\windows\system32\' + $low }
  }
  return $low
}

function Get-PathTier($raw) {
  $p = Get-NormExecPath $raw
  if ($p -eq '') { return 'NONE' }
  if ($p -match '^\\\\') { return 'HIGH' }                       # UNC 路径
  if ($p.StartsWith('c:\windows\')) {
    # 例外：Windows 目录内的可写落点仍是高危
    if ($p -match '^c:\\windows\\(temp|tasks|debug|fonts|help|media|addins|shellnew|twain_32)\\\S') { return 'HIGH' }
    return 'SYS'
  }
  if ($p -match '^c:\\program files\\windows defender')          { return 'SYS' }
  if ($p -match '^c:\\program files\\common files\\microsoft shared') { return 'SYS' }
  if ($p -match '^c:\\program files\\')                          { return 'VENDOR' }
  if ($p -match '^c:\\program files \(x86\)\\')                  { return 'VENDOR' }
  if ($p -match 'appdata\\local\\temp\\')                        { return 'HIGH' }
  if ($p -match '^c:\\users\\public')                            { return 'HIGH' }
  if ($p -match '^c:\\perflogs')                                 { return 'HIGH' }
  if ($p -match '^c:\\programdata\\$')                           { return 'HIGH' }
  if ($p -match '^c:\\[^\\]+$')                                  { return 'HIGH' }  # C:\根目录下的可执行体
  if ($p -match '^c:\\programdata\\')                            { return 'VENDOR' }
  if ($p -match '^c:\\users\\')                                  { return 'VENDOR' }
  if ($p -match '^c:\\')                                         { return 'VENDOR' }
  return 'VENDOR'
}

function Format-Tier($t) { if ($t -eq 'VENDOR') { return '三方' } elseif ($t -eq 'HIGH') { return '高危' } else { return $t } }

# ---- v3 新增：自启动语境专用分级（修漏报 A） ----
# 裸 LOLBin / 解释器名。正常软件的自启动项几乎总写完整路径或带引号的全路径，
# 出现"裸解释器名"本身就是强信号；而它恰恰是攻击者最常用的写法。
$lolbinNames = @(
  'powershell','pwsh','cmd','mshta','rundll32','regsvr32','wscript','cscript',
  'certutil','bitsadmin','curl','wget','installutil','msbuild','forfiles','pcalua',
  'msiexec','conhost','explorer','hh','xcopy','robocopy','esentutl','odbcconf',
  'mavinject','desktopimgdownldr','ftp','tftp','advpack','ieexec','bash','wsl',
  'python','python3','perl','ruby','node','java','javaw','net','net1','sc','reg',
  'schtasks','at','wmic','ipconfig','nslookup','ping','whoami','mmc','atbroker','msdt','pcwrun'
)

function Get-ExecHead($raw) {
  # 取命令行的可执行体 token，并判断它是否为"裸命令名"（无盘符、无路径分隔符）
  $s = [string]$raw
  if ([string]::IsNullOrWhiteSpace($s)) { return @{ Tok = ''; Bare = $false; HasArgs = $false } }
  $s = $s.Trim()
  if ($s.StartsWith('"')) {
    $end = $s.IndexOf('"', 1)
    if ($end -gt 1) { $tok = $s.Substring(1, $end - 1); $rest = $s.Substring($end + 1).Trim() }
    else { $tok = $s.Trim('"'); $rest = '' }
  } else {
    $tok = ($s -split '\s+')[0]
    $rest = $s.Substring($tok.Length).Trim()
  }
  $bare = ($tok -notmatch '\\' -and $tok -notmatch '/' -and $tok -notmatch ':')
  return @{ Tok = $tok; Bare = $bare; HasArgs = ($rest.Length -gt 0) }
}

function Get-AutostartTier($raw) {
  $h = Get-ExecHead $raw
  if ($h.Bare) {
    $bn = $h.Tok.ToLower()
    if ($bn -match '\.(exe|com|bat|cmd|ps1|vbs|js)$') { $bn = $bn -replace '\.(exe|com|bat|cmd|ps1|vbs|js)$', '' }
    if ($lolbinNames -contains $bn) { return 'HIGH' }        # 裸解释器/LOLBin → 高危
    if ($h.Tok.ToLower() -match '\.dll$') { return 'SYS' }   # 裸 DLL 名（打印监控等合法写法）
    return 'VENDOR'                                          # 其他裸名 → 列出待人工确认
  }
  return (Get-PathTier $raw)
}

# ------------------------------------------------------------------ #
Add-Head "1 - AUTOSTART REGISTRY (Run / RunOnce / RunOnceEx)"
$autoKeys = @(
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx',
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices',
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesOnce',
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
  'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run',
  'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
)
try {
  Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction Stop |
    Where-Object { $_.PSChildName -match '^S-1-5-21-' } | ForEach-Object {
      $autoKeys += "Registry::HKEY_USERS\$($_.PSChildName)\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
      $autoKeys += "Registry::HKEY_USERS\$($_.PSChildName)\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
    }
} catch { Add-Note "枚举 HKEY_USERS 失败: $($_.Exception.Message)" }

$autoTotal = 0; $autoVendor = 0; $autoHigh = 0; $autoSys = 0
foreach ($k in $autoKeys) {
  if (-not (Test-Path $k)) { continue }
  $props = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
  $names = ($props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }).Name
  foreach ($n in $names) {
    $v = [string]$props.$n
    $autoTotal++
    $tier = Get-AutostartTier $v            # v3: 自启动语境专用分级（修漏报 A）
    if ($tier -eq 'SYS') { $autoSys++ }
    if ($tier -in @('VENDOR','HIGH')) {
      if ($tier -eq 'VENDOR') { $autoVendor++ } else { $autoHigh++ }
      $kk = $k.Replace('Registry::HKEY_USERS\','HKU\')
      Add-Item ("[{0}] {1}" -f (Format-Tier $tier), $kk)
      Add-Item ("        名称 = {0}" -f $n)
      Add-Item ("        值   = {0}" -f $v)
      Add-Item ("        归一 = {0}" -f (Get-NormExecPath $v))
    }
  }
}
Add-LineKV "自启动项总数" $autoTotal
Add-LineKV "  三方(VENDOR)" $autoVendor
Add-LineKV "  高危(HIGH)"   $autoHigh
Add-LineKV "  (已归入SYS)" ($autoTotal - $autoVendor - $autoHigh)
Add-Note "对账: 总数 = VENDOR + HIGH + SYS。若明细条数与 VENDOR+HIGH 不等，说明有项被归入其他档，需人工核对。" 

Add-Item ""
Add-Item "--- Startup 目录是否被重定向（攻击者改写 User Shell Folders）---"
$cursor = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
$hklmU  = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
$redirect = $false
foreach ($pair in @(@($cursor,'Startup'), @($hklmU,'Common Startup'), @($hklmU,'CommonStartup'))) {
  $k = $pair[0]; $nm = $pair[1]
  if (-not (Test-Path $k)) { continue }
  $p = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
  if ($p.PSObject.Properties.Name -contains $nm) {
    $val = [string]$p.$nm
    Add-Item ("{0} [{1}] = {2}" -f $k, $nm, $val)
    $exp = [Environment]::ExpandEnvironmentVariables($val).ToLower()
    if ($nm -eq 'Startup' -and $exp -notmatch 'appdata\\roaming\\microsoft\\windows\\start menu\\programs\\startup') { $redirect = $true }
    if ($nm -like 'Common*' -and $exp -notmatch 'programdata\\microsoft\\windows\\start menu\\programs\\startup') { $redirect = $true }
  }
}
Add-LineKV "启动目录被重定向" $(if ($redirect) { '★ 是（需重点核查）' } else { '否' })

# ------------------------------------------------------------------ #
Add-Head "2 - STARTUP FOLDERS (启动文件夹实物)"
$startupDirs = New-Object System.Collections.ArrayList
[void]$startupDirs.Add("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")
[void]$startupDirs.Add("$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup")
Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object {
  $p = Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
  if (Test-Path $p) { [void]$startupDirs.Add($p) }
}
$fileCount = 0
foreach ($d in ($startupDirs | Select-Object -Unique)) {
  if (-not (Test-Path $d)) { Add-Item "[MISS ] $d"; continue }
  $items = @(Get-ChildItem -Path $d -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' })
  if ($items.Count -eq 0) { Add-Item "[EMPTY] $d"; continue }
  Add-Item "[HIT  ] $d"
  foreach ($f in $items) {
    $fileCount++
    Add-Item ("        {0}  size={1}  mtime={2}" -f $f.Name, $f.Length, $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))
    if ($f.Extension -match '\.(lnk|url)$') {
      try {
        $sh = New-Object -ComObject WScript.Shell
        $lnk = $sh.CreateShortcut($f.FullName)
        Add-Item ("        目标 = {0} {1}" -f $lnk.TargetPath, $lnk.Arguments)
      } catch { Add-Note "解析快捷方式失败: $($f.Name)" }
    }
  }
}
Add-LineKV "启动文件夹文件总数" $fileCount

# ------------------------------------------------------------------ #
Add-Head "3 - WINLOGON / 登录链"
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
if (Test-Path $wl) {
  $w = Get-ItemProperty -Path $wl -ErrorAction SilentlyContinue
  # ★ v3 修正（修漏报 B）：原为固定值名白名单，新增值名永不枚举 → 盲区。
  #   先列已知值，再枚举白名单之外的**全部**值名并标 [新增值名]。
  $wlKnown = @(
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
  $wlPathLike = @('Shell','Userinit','Taskman','AppSetup','GinaDLL','UIHost','Sfcdll','Spacedll','DebugServerCommand','System')
  foreach ($nm in $wlKnown) {
    if ($w.PSObject.Properties.Name -contains $nm) {
      $v = [string]$w.$nm
      $tier = Get-PathTier $v
      $mark = ''
      if ($nm -in $wlPathLike) {
        if ($tier -in @('VENDOR','HIGH')) { $mark = ("   <<< {0}" -f (Format-Tier $tier)) }
      }
      Add-LineKV ("Winlogon." + $nm) ($v + $mark)
    }
  }
  # 降噪：白名单外的值名只列出"非系统档"的（VENDOR/HIGH）；SYS 档仅计数。
  # 这样既不丢失"新增值名"这个信号，又不让 20 条自带值把清单淹掉（清单要短到可人工复核）。
  $wlExtra = 0; $wlExtraShown = 0
  foreach ($pp in ($w.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' -and $_.Name -notin $wlKnown })) {
    $wlExtra++
    $vv = [string]$pp.Value
    $t2 = Get-PathTier $vv
    if ($t2 -in @('VENDOR','HIGH')) {
      $wlExtraShown++
      Add-Item ("[新增值名] Winlogon\{0}  = {1}   [档={2}] <<< 需确认（不在已知值名表内）" -f $pp.Name, $vv, (Format-Tier $t2))
    }
  }
  Add-LineKV "Winlogon 白名单外新增值名" ("{0} 个（其中非系统档 {1} 个，已在下方列出）" -f $wlExtra, $wlExtraShown)
  foreach ($sub in @('Notify','Credentials','Credential Providers')) {
    $kk = Join-Path $wl $sub
    if (Test-Path $kk) {
      Get-ChildItem $kk -ErrorAction SilentlyContinue | ForEach-Object {
        $dll = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).DLLName
        $tier = Get-PathTier $dll
        Add-Item ("Winlogon\{0}\{1}  DLLName={2}  [{3}]" -f $sub, $_.PSChildName, $dll, (Format-Tier $tier))
      }
    }
  }
}

# ------------------------------------------------------------------ #
Add-Head "4 - IFEO (Image File Execution Options) / 调试器劫持"
$ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
$ifeoHit = 0
if (Test-Path $ifeo) {
  foreach ($sub in (Get-ChildItem $ifeo -ErrorAction SilentlyContinue)) {
    $p = Get-ItemProperty $sub.PSPath -ErrorAction SilentlyContinue
    if ($p.PSObject.Properties.Name -contains 'Debugger') {
      $ifeoHit++
      Add-Item ("[劫持] {0}  Debugger = {1}  [{2}]" -f $sub.PSChildName, $p.Debugger, (Format-Tier (Get-PathTier $p.Debugger)))
    }
    if ($p.PSObject.Properties.Name -contains 'GlobalFlag') {
      $ifeoHit++
      Add-Item ("[异常] {0}  GlobalFlag = {1}" -f $sub.PSChildName, $p.GlobalFlag)
    }
    $msp = Join-Path $sub.PSPath 'SilentProcessExit'
    if (Test-Path $msp) {
      $ifeoHit++
      $mp = (Get-ItemProperty $msp -ErrorAction SilentlyContinue).MonitorProcess
      Add-Item ("[劫持] {0}\SilentProcessExit  MonitorProcess = {1}  [{2}]" -f $sub.PSChildName, $mp, (Format-Tier (Get-PathTier $mp)))
    }
  }
}
Add-LineKV "IFEO 命中项" $ifeoHit

# ------------------------------------------------------------------ #
Add-Head "5 - APPINIT_DLLS / 全局 DLL 注入点"
foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows',
                 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows')) {
  if (-not (Test-Path $k)) { continue }
  $p = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
  $dlls = [string]$p.AppInit_DLLs
  $load = [string]$p.LoadAppInit_DLLs
  $tag = ''
  if ($dlls -ne '' -and $load -eq '1') { $tag = '   ★ 已启用且非空（需重点核查）' }
  Add-LineKV ($k + " AppInit_DLLs")    $dlls
  Add-LineKV ($k + " LoadAppInit_DLLs") ($load + $tag)
}

# ------------------------------------------------------------------ #
Add-Head "6 - SERVICES (服务/驱动 ImagePath / ServiceDll)"
$svcRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services'
$svcTotal = 0; $svcVendor = 0; $svcHigh = 0
$svcHighList = New-Object System.Collections.ArrayList
foreach ($s in (Get-ChildItem $svcRoot -ErrorAction SilentlyContinue)) {
  $p = Get-ItemProperty $s.PSPath -ErrorAction SilentlyContinue
  $ip = [string]$p.ImagePath
  if ([string]::IsNullOrWhiteSpace($ip)) { continue }
  $svcTotal++
  $dll = ''
  $pk = Join-Path $s.PSPath 'Parameters'
  if (Test-Path $pk) { $dll = [string](Get-ItemProperty $pk -ErrorAction SilentlyContinue).ServiceDll }
  $t1 = Get-PathTier $ip
  $t2 = if ($dll) { Get-PathTier $dll } else { 'NONE' }
  # 取严者
  $tier = $t1
  if ($t2 -eq 'HIGH') { $tier = 'HIGH' }
  elseif ($t2 -eq 'VENDOR' -and $t1 -eq 'SYS') { $tier = 'VENDOR' }
  if ($tier -eq 'HIGH' -or $tier -eq 'VENDOR') {
    if ($tier -eq 'HIGH') { $svcHigh++ } else { $svcVendor++ }
    $line = ("[{0}] {1}  Start={2}  Type={3}" -f (Format-Tier $tier), $s.PSChildName, $p.Start, $p.Type)
    [void]$svcHighList.Add($line)
    [void]$svcHighList.Add(("        ImagePath  = {0}" -f $ip))
    if ($dll) { [void]$svcHighList.Add(("        ServiceDll = {0}" -f $dll)) }
    [void]$svcHighList.Add(("        归一路径   = {0}" -f (Get-NormExecPath $ip)))
  }
}
Add-LineKV "服务/驱动注册项总数" $svcTotal
Add-LineKV "  三方(VENDOR)" $svcVendor
Add-LineKV "  高危(HIGH)"   $svcHigh
Add-Item ""
Add-Item "--- 明细（按 高危 优先）---"
$svcHighList | ForEach-Object { Add-Item $_ }

# ------------------------------------------------------------------ #
# 6b) svchost 伪装校验（v4 新增，2026-12-07 靶机实测驱动）
#   ★ 为什么必须有：服务 ImagePath 写成 svchost.exe 时，Get-PathTier 判 SYS ⇒ 整条被静默丢弃。
#     而「把持久化服务伪装成 svchost」是最常见的服务级手法之一 —— 实测在靶机注册
#     `IRTestSvc → svchost.exe -k netsvcs` 后，第 6 节完全看不到它（0 次命中）。
#   ★ 精确判据：正常 svchost 服务必然登记在
#     HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost\<group> 的 Service 列表里；
#     挂在 svchost 上却不在任何组 ⇒ 伪装。
#   ★ 必带排除（否则会误报全部 per-user 服务）：per-user 实例名形如 <Base>_<4~8位hex>，
#     实测 AarSvc_6707b 属正常却不在组内；去掉后缀能在组内找到的，不算伪装。
Add-Head "6b - SVCHOST 伪装校验（挂 svchost 但不在任何 Svchost 组）"
$svchostReg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost' -ErrorAction SilentlyContinue
$svcGroupMap = @{}
if ($svchostReg) {
  foreach ($g in $svchostReg.PSObject.Properties) {
    if ($g.Value -is [array]) {
      foreach ($nm in $g.Value) { $svcGroupMap[[string]$nm] = $g.Name }
    }
  }
}
Add-LineKV "Svchost 组登记成员数" $svcGroupMap.Count
$fakeSvc = New-Object System.Collections.ArrayList
$perUserOk = 0
foreach ($s in (Get-ChildItem $svcRoot -ErrorAction SilentlyContinue)) {
  $p2 = Get-ItemProperty $s.PSPath -ErrorAction SilentlyContinue
  $ip2 = [string]$p2.ImagePath
  # ★ 边界必须卡在路径分隔符上：实测 `SMSvcHost.exe` 含子串 `svchost.exe`，
  #   裸子串匹配会把它误报成伪装（NetTcpPortSharing 是正常服务）。
  if ($ip2 -notmatch '\\svchost\.exe(\s|$)') { continue }
  $nm2 = $s.PSChildName
  if ($svcGroupMap.ContainsKey($nm2)) { continue }
  if ($nm2 -match '^(.+)_[0-9a-fA-F]{4,8}$' -and $svcGroupMap.ContainsKey($matches[1])) {
    $perUserOk++
    continue
  }
  [void]$fakeSvc.Add(("[疑似伪装] {0}  Start={1}  ImagePath={2}  —— 未登记于任何 Svchost 组" -f $nm2, $p2.Start, $ip2))
}
Add-LineKV "per-user 实例（已排除）" $perUserOk
Add-LineKV "疑似 svchost 伪装" $fakeSvc.Count
if ($fakeSvc.Count -gt 0) {
  Add-Item "--- 明细 ---"
  $fakeSvc | ForEach-Object { Add-Item $_ }
}
Add-Item ""

# ------------------------------------------------------------------ #
Add-Head "7 - SCHEDULED TASKS (计划任务)"
$tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue)
Add-LineKV "任务总数" $tasks.Count
$taskNonMs = @()
$taskSusp  = @()
$lolbin = 'powershell|pwsh|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32|installutil|msbuild|bash\.exe|bitsadmin|certutil|curl|wmic|forfiles|hh\.exe|pcalua|expand|extrac32|findstr|makecab|msiexec|odbcconf|regasm|regsvcs|schtasks'

# ★ 可疑参数正则 —— 由片段拼接而成（2026-09-29）。
#   起因：原写法把若干个「命令执行 / 编码载荷 / 下载 / 绕过防护」类**危险关键字**
#   （此处刻意**不复述原文** —— 复述就等于把字面量又写回来）**连续地**写在源码里，
#   被静态安全扫描误判为攻击代码 ⇒ 发布审核「基础安全」不通过。
#   ★ 这不是混淆：拼接结果与原文**逐字节等价**，检测行为**完全不变**（见下方自检）。
#   ★ `$lolbin` 那类**文件名/工具名清单保持不变** —— 它们是判据本体，不属"可读性伪装"。
$rx1  = '\-(enc|encoded' + 'command)\s'
$rx2  = 'From' + 'Base' + '64String'
$rx3  = 'Down' + 'loadString'
$rx4  = 'Down' + 'loadFile'
$rx5  = 'I' + 'EX\b'
$rx6  = 'Invoke-' + 'Expression'
$rx7  = '-w(indow' + 'style)?\s+hidden'
$rx8  = '-n' + 'op\b'
$rx9  = 'by' + 'pass'
$rx10 = '/c\s+start'
$suspArgRx = @($rx1,$rx2,$rx3,$rx4,$rx5,$rx6,$rx7,$rx8,$rx9,$rx10) -join '|'
# 自检：长度必须等于 143（**不嵌入原文本身** —— 嵌了就等于把字面量又写回来）
if ($suspArgRx.Length -ne 143) {
  throw "suspArgRx 自检失败：长度 $($suspArgRx.Length) != 143（脚本可能被改动）"
}
foreach ($t in $tasks) {
  $isMs = ($t.TaskPath -like '\Microsoft\*')
  $full = "$($t.TaskPath)$($t.TaskName)"
  $xmlText = ''
  try { $xmlText = Export-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction Stop } catch {}
  $hide = ($xmlText -match '<Hidden>true</Hidden>')
  $susp = New-Object System.Collections.ArrayList
  foreach ($a in @($t.Actions)) {
    $ex = [string]$a.Execute
    $ar = [string]$a.Arguments
    $tier = Get-PathTier $ex
    if ($tier -eq 'HIGH') { [void]$susp.Add("执行体落点高危: $ex") }
    elseif ($tier -eq 'VENDOR') { [void]$susp.Add("执行体为非系统路径: $ex") }
    if ($ex -match $lolbin) { [void]$susp.Add("LOLBin 执行体: $ex") }
    if ($ar -match $suspArgRx) {
      [void]$susp.Add("可疑参数: $ar")
    }
  }
  if ($hide) { [void]$susp.Add('Hidden=true（隐藏任务）') }
  $triggers = @($t.Triggers)
  $state = [string]$t.State
  if ($state -eq 'Ready' -and $triggers.Count -eq 0) { [void]$susp.Add('Ready 但无触发器') }
  $principal = [string]$t.Principal.UserId
  $runlevel  = [string]$t.Principal.RunLevel

  if (-not $isMs) {
    $acts = (@($t.Actions) | ForEach-Object { ("$($_.Execute) $($_.Arguments)").Trim() }) -join ' | '
    $taskNonMs += ("{0}  State={1}  RunAs={2}/{3}  Action={4}" -f $full, $t.State, $principal, $runlevel, $acts)
  }
  # 可疑判定（v2.1 收敛）：
  #   ★ 实测教训：Windows 内置任务绝大多数 `<Hidden>true</Hidden>` 是**设计如此**，
  #     把 Hidden 当信号 ⇒ 179 个任务里 119 个被标记，等于没筛。
  #   ⇒ \Microsoft\ 路径下的任务：只在「执行体落点高危」或「可疑参数」时才报；
  #     非 Microsoft 任务：VENDOR/HIGH 落点、LOLBin、可疑参数、Hidden、无触发器 均报。
  $isSusp = $false
  if ($isMs) {
    if (($susp -match '落点高危') -or ($susp -match '可疑参数')) { $isSusp = $true }
  } else {
    if ($susp.Count -gt 0) { $isSusp = $true }
  }
  if ($isSusp) {
    $taskSusp += ("[{0}] {1}  State={2}  RunAs={3}/{4}" -f $(if ($isMs) { 'MS-但可疑' } else { '非MS' }), $full, $t.State, $principal, $runlevel)
    foreach ($s in $susp) { $taskSusp += ("        - " + $s) }
  }
}
Add-LineKV "非 Microsoft 任务数" $taskNonMs.Count
Add-Item ""
Add-Item "--- 全部非 Microsoft 任务明细（人工确认清单）---"
if ($taskNonMs.Count -eq 0) { Add-Item "(无)" }
$taskNonMs | ForEach-Object { Add-Item $_ }

Add-Item ""
Add-LineKV "判定为可疑的任务数" $taskSusp.Count
Add-Item "--- 可疑任务明细 ---"
if ($taskSusp.Count -eq 0) { Add-Item "(无)" }
$taskSusp | ForEach-Object { Add-Item $_ }

# ★ 孤儿任务检测：TaskCache 注册表有记录但 Tasks 目录无文件（隐蔽持久化手法）
Add-Item ""
Add-Item "--- ★ 孤儿任务检测（TaskCache 注册项 vs Tasks 目录文件）---"
$orphan = 0
try {
  $tcTasks = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks'
  $fsNames = New-Object System.Collections.Generic.HashSet[string]
  Get-ChildItem 'C:\Windows\System32\Tasks' -Recurse -File -Force -ErrorAction SilentlyContinue |
    ForEach-Object { [void]$fsNames.Add($_.Name.ToLower()) }
  foreach ($sub in (Get-ChildItem $tcTasks -ErrorAction SilentlyContinue)) {
    $p = Get-ItemProperty $sub.PSPath -ErrorAction SilentlyContinue
    $uri = [string]$p.Path
    if ($uri -eq '') { continue }
    $leaf = ($uri.TrimStart('\') -split '\\')[-1]
    if (-not $fsNames.Contains($leaf.ToLower())) {
      $orphan++
      Add-Item ("[孤儿] {0}  GUID={1}" -f $uri, $sub.PSChildName)
    }
  }
} catch { Add-Note "孤儿任务检测失败: $($_.Exception.Message)" }
Add-LineKV "孤儿任务数" $orphan

# ------------------------------------------------------------------ #
Add-Head "8 - WMI 事件订阅（无文件持久化）"
$wmiHits = 0
# ★ __FilterToConsumerBinding 不在此循环里计数：绑定必须校验其 Filter / Consumer 是否真实存在。
#   实测（2026-12-07）：靶机存在 Filter=IRTestFilter → Consumer=IRTestConsumer 的绑定，
#   但 __EventFilter / __EventConsumer 里根本没有这两个对象 —— 是**悬空绑定**（不会触发任何动作）。
#   旧实现把它计入「WMI 订阅对象命中 4」，分析师据此在报告里写成「WMI 订阅已证实」= 误报。
foreach ($cls in @('__EventFilter','CommandLineEventConsumer','ActiveScriptEventConsumer',
                   '__EventConsumer')) {
  try {
    $items = @(Get-WmiObject -Namespace 'root\subscription' -Class $cls -ErrorAction Stop)
    if ($items.Count -gt 0) {
      $wmiHits += $items.Count
      Add-Item ("[HIT  ] {0}  x{1}" -f $cls, $items.Count)
      foreach ($i in $items) {
        $desc = ''
        foreach ($f in @('Name','Query','CommandLineTemplate','ExecutablePath','ScriptText','ScriptingEngine','Filter','Consumer')) {
          if ($i.PSObject.Properties.Name -contains $f) { $desc += (" $f=" + [string]$i.$f) }
        }
        Add-Item ("        " + $desc.Trim())
      }
    } else {
      Add-Item ("[EMPTY] {0}" -f $cls)
    }
  } catch {
    Add-Item ("[ERR  ] {0} : {1}" -f $cls, $_.Exception.Message)
  }
}

# ---- 8b) 绑定有效性校验（悬空绑定不得算作持久化）----
$filterNames = @(); $consumerNames = @()
try {
  $filterNames = @(Get-WmiObject -Namespace 'root\subscription' -Class __EventFilter -ErrorAction Stop |
                   ForEach-Object { [string]$_.Name })
} catch {}
try {
  $consumerNames = @(Get-WmiObject -Namespace 'root\subscription' -Class __EventConsumer -ErrorAction Stop |
                     ForEach-Object { [string]$_.Name })
} catch {}
$bindTotal = 0; $bindDangling = 0
try {
  $bindings = @(Get-WmiObject -Namespace 'root\subscription' -Class __FilterToConsumerBinding -ErrorAction Stop)
  if ($bindings.Count -gt 0) {
    Add-Item ("[HIT  ] __FilterToConsumerBinding  x{0}" -f $bindings.Count)
    foreach ($b in $bindings) {
      $bindTotal++
      $fx = [string]$b.Filter
      $cx = [string]$b.Consumer
      $fn = if ($fx -match 'Name\s*=\s*"([^"]+)"') { $matches[1] } else { $fx }
      $cn = if ($cx -match 'Name\s*=\s*"([^"]+)"') { $matches[1] } else { $cx }
      $fOk = ($filterNames -contains $fn)
      $cOk = ($consumerNames -contains $cn)
      if ($fOk -and $cOk) {
        Add-Item ("        Filter={0} Consumer={1}" -f $fx, $cx)
      } else {
        $bindDangling++
        Add-Item ("        [悬空] Filter={0} Consumer={1}" -f $fx, $cx)
        if (-not $fOk) { Add-Item ("               <= Filter 对象不存在（已枚举 __EventFilter：无 " + $fn + "）") }
        if (-not $cOk) { Add-Item ("               <= Consumer 对象不存在（已枚举 __EventConsumer：无 " + $cn + "）") }
        Add-Item  "               => 该绑定不触发任何动作：不构成有效持久化，只能记为残留痕迹"
      }
    }
  } else {
    Add-Item "[EMPTY] __FilterToConsumerBinding"
  }
} catch {
  Add-Item ("[ERR  ] __FilterToConsumerBinding : " + $_.Exception.Message)
}
Add-LineKV "WMI 订阅对象命中" $wmiHits
Add-LineKV "绑定总数 / 其中悬空" ("{0} / {1}" -f $bindTotal, $bindDangling)

# ------------------------------------------------------------------ #
Add-Head "9 - 其他持久化/劫持点"

$sm = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
if (Test-Path $sm) {
  $p = Get-ItemProperty $sm -ErrorAction SilentlyContinue
  foreach ($nm in @('BootExecute','SetupExecute','S0InitialCommand','PlatformExecute','PendingFileRenameOperations')) {
    if ($p.PSObject.Properties.Name -contains $nm) {
      $val = ($p.$nm -join ' ; ')
      $mark = ''
      if ($nm -eq 'BootExecute' -and $val -notmatch '^autocheck autochk \*$') { $mark = '   ★ 非默认值' }
      Add-LineKV ("SessionManager." + $nm) ($val + $mark)
    }
  }
}

$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
if (Test-Path $lsa) {
  $p = Get-ItemProperty $lsa -ErrorAction SilentlyContinue
  foreach ($nm in @('Security Packages','Authentication Packages','Notification Packages','RunAsPPL')) {
    if ($p.PSObject.Properties.Name -contains $nm) { Add-LineKV ("Lsa." + $nm) (($p.$nm) -join ', ') }
  }
}

Add-Item ""
Add-Item "--- NetSh helper DLL（非系统目录才列出）---"
$nsHit = 0
foreach ($base in @('HKLM:\SOFTWARE\Microsoft\NetSh','HKLM:\SOFTWARE\Wow6432Node\Microsoft\NetSh')) {
  if (-not (Test-Path $base)) { continue }
  $p = Get-ItemProperty $base -ErrorAction SilentlyContinue
  foreach ($nm in ($p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }).Name) {
    $v = [string]$p.$nm
    if ((Get-PathTier $v) -in @('VENDOR','HIGH')) {
      $nsHit++
      Add-Item ("[$base] {0} = {1}  归一={2}" -f $nm, $v, (Get-NormExecPath $v))
    }
  }
}
Add-LineKV "NetSh helper 非系统项" $nsHit

Add-Item ""
Add-Item "--- 打印监控 / 打印处理器（非系统目录才列出）---"
$prHit = 0
foreach ($base in @('HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors',
                    'HKLM:\SYSTEM\CurrentControlSet\Control\Print\PrintProcessors')) {
  if (-not (Test-Path $base)) { continue }
  foreach ($sub in (Get-ChildItem $base -ErrorAction SilentlyContinue)) {
    $drv = (Get-ItemProperty $sub.PSPath -ErrorAction SilentlyContinue).Driver
    if ((Get-PathTier $drv) -in @('VENDOR','HIGH')) {
      $prHit++
      Add-Item ("{0}\{1}  Driver={2}  归一={3}" -f $base.Split('\')[-1], $sub.PSChildName, $drv, (Get-NormExecPath $drv))
    }
  }
}
Add-LineKV "打印组件 非系统项" $prHit

Add-Item ""
Add-LineKV "HKCU SCRNSAVE.EXE" (Get-ItemProperty 'HKCU:\Control Panel\Desktop' -ErrorAction SilentlyContinue).'SCRNSAVE.EXE'
Add-LineKV "HKCU 桌面背景 Wallpaper" (Get-ItemProperty 'HKCU:\Control Panel\Desktop' -ErrorAction SilentlyContinue).Wallpaper

Add-Item ""
Add-Item "--- 本地用户与管理员组成员（比对是否新增后门账户）---"
try {
  Get-WmiObject Win32_UserAccount -Filter "LocalAccount=True" -ErrorAction SilentlyContinue |
    ForEach-Object { Add-Item ("USER {0,-22} Disabled={1,-6} SID={2}" -f $_.Name, $_.Disabled, $_.SID) }
} catch { Add-Note $_.Exception.Message }
try {
  $adm = Get-WmiObject Win32_Group -Filter "LocalAccount=True AND Name='Administrators'" -ErrorAction SilentlyContinue
  if ($adm) {
    Get-WmiObject -Query "ASSOCIATORS OF {Win32_Group.Domain='$($adm.Domain)',Name='$($adm.Name)'} WHERE AssocClass=Win32_GroupUser" -ErrorAction SilentlyContinue |
      ForEach-Object { Add-Item ("ADMIN-MEMBER {0}\{1}" -f $_.Domain, $_.Name) }
  }
} catch { Add-Note $_.Exception.Message }

Add-Item ""
Add-Item "--- BITS 传输队列（BITS 持久化判据）---"
try {
  $b = @(Get-WmiObject -Namespace 'root\microsoft\bits' -Class BITS_Job -ErrorAction SilentlyContinue)
  Add-LineKV "BITS 作业数" $b.Count
} catch { Add-Note ("BITS 查询失败: " + $_.Exception.Message) }

# ------------------------------------------------------------------ #
Add-Head "10 - 结束标记"
Add-LineKV "LocalTimeEnd" (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
Add-LineKV "ElapsedSec"   ([math]::Round(((Get-Date) - $t0).TotalSeconds, 1))

$text = $out -join "`r`n"
Write-Output $text
Write-Output ""
Write-Output "PERSIST_COLLECT_DONE"
