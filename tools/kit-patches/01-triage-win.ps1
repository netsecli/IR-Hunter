# IR-Hunter · Windows 应急采集（只读）
# 用法（由 ir_remote_run.py 下发执行）：
#   powershell -NoProfile -ExecutionPolicy Bypass -File 01-triage-win.ps1 -Out "C:\Windows\Temp\ir-win-<ts>"
# 说明：本脚本只做读取，不修改目标机；所有产出写进 -Out 目录，供平台回拷。
param(
  [string]$Out = "",
  [string]$OutDir = "",
  [switch]$Help
)

$ErrorActionPreference = "Continue"
if ($Help) { Write-Output "用法: 01-triage-win.ps1 -Out <输出目录>"; exit 0 }

$dir = if ($Out) { $Out } elseif ($OutDir) { $OutDir } else { Join-Path $env:TEMP ("ir-win-" + (Get-Date -Format "yyyyMMdd-HHmmss")) }
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$bundle = Join-Path $dir "triage-win.txt"
$log = New-Object System.Collections.ArrayList

function Sec([string]$n, [string]$title) {
  [void]$log.Add("")
  [void]$log.Add(("########### " + $n + ". " + $title))
  [void]$log.Add("")
}
function Run([string]$n, [string]$title, [scriptblock]$body) {
  Sec $n $title
  try { $r = & $body 2>&1; foreach ($line in $r) { [void]$log.Add([string]$line) } }
  catch { [void]$log.Add("!! 本节采集失败: " + $_.Exception.Message) }
}

# ── 0. 基本信息 ───────────────────────────────────────────────────────────────
Sec "0" "基本信息"
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
[void]$log.Add("采集时间: " + (Get-Date -Format "yyyy-MM-dd HH:mm:ss zzz"))
[void]$log.Add("主机名: " + $env:COMPUTERNAME)
[void]$log.Add("当前账号: " + (whoami))
[void]$log.Add("系统: " + $os.Caption + " " + $os.Version + " build " + $os.BuildNumber)
[void]$log.Add("启动时间: " + $os.LastBootUpTime)
[void]$log.Add("运行时长: " + ((Get-Date) - $os.LastBootUpTime).ToString())
[void]$log.Add("时区: " + (Get-TimeZone).Id)
[void]$log.Add("PS 版本: " + $PSVersionTable.PSVersion.ToString())
[void]$log.Add("域名/工作组: " + (Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).Domain)

# ── 1. 进程（带命令行）──────────────────────────────────────────────────────
Run "1" "进程列表（名称 | PID | 父PID | 启动时间 | 账号 | 路径 | 命令行）" {
  Get-CimInstance Win32_Process | Sort-Object Name | ForEach-Object {
    $o = $null; try { $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue } catch {}
    $own = if ($o) { $o.Domain + "\" + $o.User } else { "" }
    $st = try { $_.CreationDate } catch { "" }
    "{0} | {1} | {2} | {3} | {4} | {5} | {6}" -f $_.Name, $_.ProcessId, $_.ParentProcessId, $st, $own, $_.ExecutablePath, $_.CommandLine
  }
}

# ── 2. 网络连接 ───────────────────────────────────────────────────────────────
Run "2" "网络连接（监听 + 已建立）" {
  Get-NetTCPConnection -ErrorAction SilentlyContinue |
    Where-Object { $_.State -eq "Listen" -or $_.State -eq "Established" } |
    Sort-Object State, LocalPort | ForEach-Object {
      $p = try { (Get-Process -Id $_.OwningProcess -ErrorAction Stop).ProcessName } catch { "?" }
      "{0} | {1}:{2} -> {3}:{4} | PID {5} ({6})" -f $_.State, $_.LocalAddress, $_.LocalPort, $_.RemoteAddress, $_.RemotePort, $_.OwningProcess, $p
    }
}

# ── 3. 服务 ───────────────────────────────────────────────────────────────────
Run "3" "服务（自动启动 + 运行中，含二进制路径）" {
  Get-CimInstance Win32_Service | Sort-Object Name | ForEach-Object {
    "{0} | 状态={1} | 启动={2} | 账号={3} | {4}" -f $_.Name, $_.State, $_.StartMode, $_.StartName, $_.PathName
  }
}

# ── 4. 自启动项 ───────────────────────────────────────────────────────────────
Run "4" "自启动项（注册表 Run / 启动目录 / 计划任务）" {
  foreach ($k in @(
      "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
      "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
      "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
      "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
      "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce")) {
    if (Test-Path $k) {
      $it = Get-ItemProperty $k
      foreach ($p in $it.PSObject.Properties) {
        if ($p.Name -notlike "PS*") { "[注册表] " + $k + " :: " + $p.Name + " = " + $p.Value }
      }
    }
  }
  foreach ($d in @("$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
                   "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup")) {
    if (Test-Path $d) { Get-ChildItem $d -File -ErrorAction SilentlyContinue | ForEach-Object { "[启动目录] " + $_.FullName } }
  }
  Get-ScheduledTask -ErrorAction SilentlyContinue |
    Where-Object { $_.TaskPath -notlike "\Microsoft\*" -and $_.State -ne "Disabled" } |
    ForEach-Object {
      $act = ($_.Actions | ForEach-Object { $_.Execute + " " + $_.Arguments }) -join " ;; "
      "[计划任务] " + $_.TaskPath + $_.TaskName + " | 状态=" + $_.State + " | " + $act
    }
}

# ── 5. 账号 ───────────────────────────────────────────────────────────────────
Run "5" "本地账号与管理员组" {
  net user
  ""
  net localgroup administrators
  ""
  Get-LocalUser -ErrorAction SilentlyContinue |
    ForEach-Object { "{0} | 启用={1} | 上次登录={2} | 口令到期={3} | 描述={4}" -f $_.Name, $_.Enabled, $_.LastLogon, $_.PasswordExpires, $_.Description }
}

# ── 6. 登录与进程创建事件（近 24 小时）────────────────────────────────────────
Run "6" "安全事件（近 24 小时：4624 登录成功 / 4625 失败 / 4688 进程创建 / 4720 建账号）" {
  $since = (Get-Date).AddHours(-24)
  foreach ($id in @(4624, 4625, 4688, 4720, 4726)) {
    $ev = Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = $id; StartTime = $since } -ErrorAction SilentlyContinue
    "事件 " + $id + " 共 " + (@($ev).Count) + " 条"
    @($ev) | Select-Object -First 15 | ForEach-Object {
      "  " + $_.TimeCreated.ToString("MM-dd HH:mm:ss") + " | " + (($_.Message -split "`r?`n")[0])
    }
  }
}

# ── 7. 系统与补丁 ─────────────────────────────────────────────────────────────
Run "7" "系统事件、补丁、防护状态" {
  Get-WinEvent -FilterHashtable @{ LogName = "System"; Level = 1, 2; StartTime = (Get-Date).AddDays(-3) } -ErrorAction SilentlyContinue |
    Select-Object -First 30 | ForEach-Object { $_.TimeCreated.ToString("MM-dd HH:mm") + " | " + $_.Id + " | " + $_.ProviderName + " | " + (($_.Message -split "`r?`n")[0]) }
  ""
  "── 最近补丁 ──"
  Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending | Select-Object -First 10 |
    ForEach-Object { $_.HotFixID + " | " + $_.InstalledOn + " | " + $_.Description }
  ""
  "── Defender ──"
  $d = Get-MpComputerStatus -ErrorAction SilentlyContinue
  if ($d) { "实时保护=" + $d.RealTimeProtectionEnabled + " 反病毒启用=" + $d.AntivirusEnabled + " 签名版本=" + $d.AntivirusSignatureVersion + " 签名日期=" + $d.AntivirusSignatureLastUpdated }
  ""
  "── 防火墙 ──"
  Get-NetFirewallProfile -ErrorAction SilentlyContinue | ForEach-Object { $_.Name + ": 启用=" + $_.Enabled + " 入站默认=" + $_.DefaultInboundAction }
}

# ── 8. 可疑迹象（只给线索，不下结论）─────────────────────────────────────────
Run "8" "可疑迹象（临时目录进程 / 无签名 / 计划任务指向临时目录）" {
  $sus = Get-CimInstance Win32_Process | Where-Object {
    $_.ExecutablePath -and ($_.ExecutablePath -match "(?i)\\(Temp|Downloads|AppData\\Local\\Temp|Public)\\|powershell.*-enc|-EncodedCommand")
  }
  if (@($sus).Count -eq 0) { "（未发现明显的临时目录/编码命令进程）" }
  @($sus) | ForEach-Object { "进程 " + $_.Name + " PID " + $_.ProcessId + " | " + $_.ExecutablePath + " | " + $_.CommandLine }
  ""
  Get-ChildItem "$env:ProgramData" -Directory -ErrorAction SilentlyContinue | ForEach-Object { "ProgramData 子目录: " + $_.Name + " | 创建 " + $_.CreationTime }
}

$log -join "`r`n" | Out-File -FilePath $bundle -Encoding utf8
Write-Output ("OK 采集完成: " + $bundle)
Write-Output ("字节数: " + (Get-Item $bundle).Length)
Write-Output ("输出目录: " + $dir)
