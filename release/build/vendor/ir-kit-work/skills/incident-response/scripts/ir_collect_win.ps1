#requires -Version 5.1
<#
.SYNOPSIS
    Windows 应急响应 · 只读采集器（输出结构化 JSON）
.DESCRIPTION
    设计原则（四条，缺一条就会变成"看起来采了很多，其实没法分析"）：
      1. **只采事实，不做判断** —— 判断交给分析侧。采集器里不出现"可疑/恶意"这类结论词，
         只记录可复核的字段（路径 / 命令 / 哈希 / 签名 / 时间 / 来源）。
      2. **每条记录带来源** —— `src` 字段写清"这个值是从哪个注册表键 / 哪个命令取的"，
         否则复核时无法判断是"真没有"还是"没采到"。
      3. **单块失败不拖垮整体** —— 每块 try/catch，失败写进 meta.errors，继续跑下一块。
      4. **输出机器可读** —— 一个 JSON，不打印到控制台（控制台只打进度和文件路径）。
.PARAMETER OutDir
    输出目录，默认 C:\Windows\Temp
.PARAMETER SkipHash
    跳过文件哈希（大目录会慢），默认不跳
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\ir-collect.ps1
.NOTES
    只读：不修改注册表、不停止服务、不删除文件、不创建计划任务。
    唯一的写入是输出 JSON/ZIP 到 OutDir。
#>
[CmdletBinding()]
param(
    [string]$OutDir = "$env:WINDIR\Temp",
    [switch]$SkipHash,
    # ★ 2026-12-07：非标准用户目录里的文件**默认只记元数据、不读内容算哈希**。
    #   原因（实机触发 AV）：读用户私有文件内容会被实时防护判为"进程读取已标记文件"，
    #   既触发告警，也是不必要的隐私侵入。需要入口样本哈希的现场再显式打开。
    [switch]$HashUserDirs,
    # ★ 现场可主动排除目录（客户明确不碰的范围）
    [string[]]$ExcludeDirs = @(),
    # 网络采样窗口（秒）：采两次 TCP 快照，间隔该值。0 = 连续采两次（几乎同时）
    [int]$NetSampleSeconds = 3,
    # ★ v2.10.94 (V-1595)：双臂自证，不连事件日志也能证明「淹没型假零」被拦住
    [switch]$SelfTest
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$Script:VERSION = '1.0.0'
$Script:ERRORS = New-Object System.Collections.ArrayList
$Script:START = Get-Date

function Add-Err([string]$where, [string]$msg) {
    [void]$Script:ERRORS.Add([ordered]@{ where = $where; msg = "$msg" })
}

function Try-Block([string]$name, [scriptblock]$sb) {
    try { & $sb } catch { Add-Err $name $_.Exception.Message; $null }
}

function To-Iso($dt) {
    if ($null -eq $dt) { return $null }
    try { return ([datetime]$dt).ToString('yyyy-MM-ddTHH:mm:sszzz') } catch { return "$dt" }
}


# ============================================================
# ★ v2.10.94 (V-1595)：evtx 按 (Id, 日期) 分桶采样
# ------------------------------------------------------------
# 旧实现把多 ID 塞进一个 -MaxEvents N：Get-WinEvent 按时间倒序返回，
# 高音量「今天」的 4624/4672 会吃光上限，攻击日的 4720/4732/4625 被挤掉
# ⇒ V-938「淹没型假零」。分桶后每个 (Id, 日期) 都有独立预算，
# 且每桶同时保留「最新 N + 最早 N」，桶内再高音量也不会丢历史端点。
# ★ 只作用于已取回的内存数组，不掐 Get-WinEvent 管道（PS5.1 掐管道会
#   抛 "The pipeline has been stopped."，异常逃出 try/catch 连 JSON 都丢）。
# ============================================================
function Get-BucketedEvents {
    param([object[]]$Events, [int]$PerBucket = 25)
    $kept = New-Object System.Collections.ArrayList
    $cov  = New-Object System.Collections.ArrayList
    $groups = @($Events | Group-Object { "$($_.Id)|$($_.TimeCreated.ToString('yyyy-MM-dd'))" })
    foreach ($g in $groups) {
        $arr = @($g.Group)
        if ($arr.Count -eq 0) { continue }
        $pick = @()
        $seen = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($e in (@($arr | Select-Object -First $PerBucket) +
                        @($arr | Select-Object -Last  $PerBucket))) {
            if ($null -eq $e) { continue }
            if ($e.PSObject.Properties['RecordId']) {
                $k = "$($e.RecordId)"
            } else {
                $k = "$($e.Id)|$($e.TimeCreated.Ticks)"
            }
            if ($seen.Add($k)) { $pick += $e }
        }
        foreach ($e in $pick) { [void]$kept.Add($e) }
        [void]$cov.Add([ordered]@{
            id        = [int]($arr[0].Id)
            date      = $arr[0].TimeCreated.ToString('yyyy-MM-dd')
            truth     = $arr.Count
            kept      = $pick.Count
            truncated = ($arr.Count -gt $pick.Count)
            oldest    = To-Iso ($arr | Select-Object -Last 1).TimeCreated
            newest    = To-Iso $arr[0].TimeCreated
        })
    }
    return [pscustomobject]@{ Events = $kept.ToArray(); Coverage = $cov.ToArray() }
}

# ★ v2.10.95 (V-1599)：硬上限触顶记录原来只进 coverage，顶层 $evtx.hard_cap_hit
#   恒为 @() ⇒ 下游只读顶层字段就会把「触顶」读成「没触顶」。抽成函数，让主流程与
#   自证调同一段代码（不是把逻辑复制一遍，否则自证只能证明复制品能跑）。
function Get-CapHits {
    param([object[]]$Coverage)
    return @($Coverage | Where-Object { $_['kind'] -eq 'hard_cap_hit' })
}

function Invoke-EvtxSelfTest {
    $f = New-Object System.Collections.ArrayList
    $rid = 0
    # 采集日（高音量，排在时间最前）—— 会吃光旧逻辑的 25 条上限
    foreach ($pair in @(@(4624, 600), @(4672, 100), @(4625, 27))) {
        for ($i = 0; $i -lt $pair[1]; $i++) {
            $rid++
            [void]$f.Add([pscustomobject]@{
                Id = $pair[0]; RecordId = $rid
                TimeCreated = ([datetime]'2026-11-13 10:00:00').AddSeconds($rid)
                Message = 'fake'; ProviderName = 'Fake'; LevelDisplayName = 'Information'
            })
        }
    }
    # 攻击日（低频高价值，旧逻辑一条都拿不到）
    foreach ($pair in @(@(4720, 3), @(4732, 1), @(4625, 2), @(4624, 212), @(4672, 50))) {
        for ($i = 0; $i -lt $pair[1]; $i++) {
            $rid++
            [void]$f.Add([pscustomobject]@{
                Id = $pair[0]; RecordId = $rid
                TimeCreated = ([datetime]'2024-02-26 22:00:00').AddSeconds($rid)
                Message = 'fake'; ProviderName = 'Fake'; LevelDisplayName = 'Information'
            })
        }
    }
    $all = @($f | Sort-Object TimeCreated -Descending)
    $old = @($all | Select-Object -First 25)     # 模拟 -MaxEvents 25
    $new = Get-BucketedEvents -Events $all -PerBucket 25
    $hit = @{}
    foreach ($id in @(4720, 4732, 4625)) {
        $hit[$id] = @($new.Events | Where-Object {
            $_.Id -eq $id -and $_.TimeCreated.ToString('yyyy-MM-dd') -eq '2024-02-26'
        }).Count
    }
    $tests = @(
        @{ name = '① 旧逻辑确实淹没（4720/4732 命中 0，反例必须成立）';
           ok = (@($old | Where-Object { $_.Id -in @(4720, 4732) }).Count -eq 0) },
        @{ name = '② 新逻辑取回 4720 账户创建'; ok = ($hit[4720] -ge 1) },
        @{ name = '③ 新逻辑取回 4732 加入组';   ok = ($hit[4732] -ge 1) },
        @{ name = '④ 新逻辑取回攻击日 4625';    ok = ($hit[4625] -ge 1) },
        @{ name = '⑤ coverage 有攻击日桶且声明截断';
           ok = (@($new.Coverage | Where-Object { $_.date -eq '2024-02-26' -and $_.truncated }).Count -gt 0) },
        @{ name = '⑥ 触顶记录能被 Get-CapHits 取出（顶层字段不再恒空）';
           ok = (@(Get-CapHits -Coverage @([ordered]@{ kind = 'hard_cap_hit'; cap = 20000 },
                                            [ordered]@{ kind = 'bucket'; truncated = $false })).Count -eq 1) },
        @{ name = '⑦ 无触顶记录时返回空（反例，不许恒真）';
           ok = (@(Get-CapHits -Coverage @([ordered]@{ kind = 'bucket'; truncated = $false })).Count -eq 0) }
    )
    $bad = 0
    foreach ($t in $tests) {
        Write-Host ("  [{0}] {1}" -f $(if ($t.ok) { 'PASS' } else { 'FAIL' }), $t.name)
        if (-not $t.ok) { $bad++ }
    }
    Write-Host ("SELFTEST: {0}/{1} PASS (输入 {2} 条 / 旧逻辑 {3} 条 / 分桶后 {4} 条 / 桶 {5} 个)" -f
                 ($tests.Count - $bad), $tests.Count, $all.Count, $old.Count,
                 $new.Events.Count, $new.Coverage.Count)
    if ($bad) { return 1 }
    return 0
}

if ($SelfTest) {
    $rc94 = Invoke-EvtxSelfTest
    exit $rc94
}

function Get-Sha256([string]$path) {
    if ($SkipHash -or -not $path) { return $null }
    try {
        # -ErrorAction SilentlyContinue：签名采集会传入含非法字符的路径（如含 %VAR%），
        # 不加会刷 "Illegal characters in path." 污染控制台
        if (Test-Path -LiteralPath $path -PathType Leaf -ErrorAction SilentlyContinue) {
            return (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
        }
    } catch { }
    return $null
}

# 权限不足时返回 $null（= 没采到），而不是 $false（= 不存在）
function Test-Path-Safe([string]$path) {
    try { return (Test-Path -LiteralPath $path -ErrorAction Stop) } catch { return $null }
}

function Get-Sig([string]$path) {
    if (-not $path) { return $null }
    try {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf -ErrorAction SilentlyContinue)) { return $null }
        $s = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
        # PS5.1：if 不能直接作哈希表的值，先算再赋
        $signer = $null
        if ($s.SignerCertificate) { $signer = $s.SignerCertificate.Subject }
        return [ordered]@{
            status   = "$($s.Status)"
            signer   = $signer
        }
    } catch { return $null }
}

Write-Host "[ir-collect $Script:VERSION] 开始采集（只读）..." -ForegroundColor Cyan

# ============================================================
# 0. meta：主机与环境
# ============================================================
$meta = [ordered]@{
    script_version = $Script:VERSION
    collected_at   = (To-Iso $Script:START)
    host           = $env:COMPUTERNAME
    user           = "$env:USERDOMAIN\$env:USERNAME"
    is_admin       = $false
    errors         = @()
    clock          = [ordered]@{}
}

$sys = [ordered]@{}
Try-Block 'sys' {
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1

    $meta.is_admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    # ★ 块内赋值必须用 $script:（& $sb 是子作用域，普通赋值会被吞掉）
    $script:sys = [ordered]@{
        caption        = $os.Caption
        version        = $os.Version
        build          = $os.BuildNumber
        arch           = $os.OSArchitecture
        install_date   = To-Iso $os.InstallDate
        last_boot      = To-Iso $os.LastBootUpTime
        uptime_hours   = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 2)
        mem_total_mb   = [math]::Round($os.TotalVisibleMemorySize / 1KB)
        mem_free_mb    = [math]::Round($os.FreePhysicalMemory / 1KB)
        domain         = $cs.Domain
        part_of_domain = $cs.PartOfDomain
        domain_role    = $cs.DomainRole
        cpu            = $cpu.Name.Trim()
        cpu_cores      = $cpu.NumberOfCores
        cpu_load_pct   = $cpu.LoadPercentage
        timezone       = (Get-TimeZone).Id
        src            = 'Win32_OperatingSystem / Win32_ComputerSystem / Win32_Processor'
    }

    $meta.clock = [ordered]@{
        local_time  = To-Iso (Get-Date)
        utc_time    = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        timezone    = (Get-TimeZone).Id
        # 不调 w32tm：外部命令 stdout 编码随控制台代码页变（chcp 65001 下必乱码），
        # 会把乱码当证据写进 JSON。这里只读「配置的 NTP 源」，可复核且无编码风险；
        # 实际对时源需要时由人执行 w32tm /query /source 并肉眼确认。
        ntp_server_cfg = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters' -ErrorAction SilentlyContinue).NtpServer
    }
} | Out-Null

# ============================================================
# 1. proc：进程（含命令行 / 路径 / 签名 / 哈希 / 启动时间）
# ============================================================
Write-Host "  [1/9] 进程..."
$proc = @()
$procBag = New-Object System.Collections.ArrayList   # 块内只能通过方法调用改集合，不能改父变量
Try-Block 'proc' {
    $cpuById = @{}
    foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) {
        try { $cpuById[$p.Id] = [double]$p.CPU } catch { }
    }
    $owners = @{}
    foreach ($p in (Get-CimInstance Win32_Process)) {
        $cpuSec = $null
        if ($cpuById.ContainsKey([int]$p.ProcessId)) { $cpuSec = $cpuById[[int]$p.ProcessId] }
        $o = [ordered]@{
            pid          = $p.ProcessId
            ppid         = $p.ParentProcessId
            name         = $p.Name
            path         = $p.ExecutablePath
            cmd          = $p.CommandLine
            session      = $p.SessionId
            created      = To-Iso $p.CreationDate
            cpu_seconds  = $cpuSec
            sha256       = $null
            sig          = $null
            src          = 'Win32_Process + Get-Process'
        }
        # 只给"路径不在 System32/SysWOW64/Program Files"的做哈希与签名（省时间且更有价值）
        $lp = "$($p.ExecutablePath)".ToLower()
        if ($lp -and -not ($lp -like "$env:WINDIR\system32\*" -or
                           $lp -like "$env:WINDIR\syswow64\*" -or
                           $lp -like "$env:ProgramFiles\*" -or
                           $lp -like "${env:ProgramFiles(x86)}\*")) {
            $o.sha256 = Get-Sha256 $p.ExecutablePath
            $o.sig = Get-Sig $p.ExecutablePath
        }
        [void]$procBag.Add($o)
    }
} | Out-Null

# ============================================================
# 2. net：TCP/UDP/DNS/防火墙状态
# ============================================================
Write-Host "  [2/9] 网络连接..."
$net = [ordered]@{ tcp = @(); udp = @(); dns_cache = @(); firewall = @(); proxy = $null
                   samples = 0; sample_interval_s = 0 }
Try-Block 'net' {
    # ★ 盲区修正（2026-10-22 靶机实战）：单次快照分不清「连不上矿池（一直重试）」与
    #   「根本没有连接」—— 前者是正在挖矿的铁证，后者可能只是没启动。
    #   改为窗口内采两次：同一连接两次都在 => seen=2；只出现一次 => 短连接/重试连接。
    $hasNetCmd = $null -ne (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue)
    $snaps = @()
    for ($si = 0; $si -lt 2; $si++) {
        $rows = @()
        if ($hasNetCmd) {
            foreach ($c in (Get-NetTCPConnection -ErrorAction SilentlyContinue)) {
                $rows += [ordered]@{
                    state = "$($c.State)"
                    laddr = "$($c.LocalAddress)"; lport = $c.LocalPort
                    raddr = "$($c.RemoteAddress)"; rport = $c.RemotePort
                    pid   = $c.OwningProcess
                    src   = 'Get-NetTCPConnection'
                }
            }
        } else {
            foreach ($line in (netstat -ano | Select-Object -Skip 4)) {
                if ($line -match '^\s*(TCP|UDP)\s+(\S+):(\d+)\s+(\S+):(\d+)?\s*(\S+)?\s+(\d+)\s*$') {
                    $rport = 0
                    if ($Matches[5]) { $rport = [int]$Matches[5] }
                    $rows += [ordered]@{
                        state = $Matches[6]; laddr = $Matches[2]; lport = [int]$Matches[3]
                        raddr = $Matches[4]; rport = $rport
                        pid = [int]$Matches[7]; src = 'netstat -ano'
                    }
                }
            }
        }
        $snaps += , $rows
        if ($si -eq 0 -and $NetSampleSeconds -gt 0) { Start-Sleep -Seconds $NetSampleSeconds }
    }
    $map = [ordered]@{}
    foreach ($snap in $snaps) {
        foreach ($r in $snap) {
            $k = "{0}|{1}|{2}|{3}|{4}|{5}" -f $r.state, $r.laddr, $r.lport, $r.raddr, $r.rport, $r.pid
            if ($map.Contains($k)) {
                $map[$k].seen = $map[$k].seen + 1
            } else {
                $r.seen = 1
                $map[$k] = $r
            }
        }
    }
    $net.tcp = @($map.Values)
    $net.samples = 2
    $net.sample_interval_s = $NetSampleSeconds
} | Out-Null
Try-Block 'udp' {
    # 单独成块：Win7/2008 没有 Get-NetUDPEndpoint，不能拖垮整个 net 块
    foreach ($u in (Get-NetUDPEndpoint -ErrorAction SilentlyContinue)) {
        $net.udp += [ordered]@{ laddr = "$($u.LocalAddress)"; lport = $u.LocalPort; pid = $u.OwningProcess; src = 'Get-NetUDPEndpoint' }
    }
} | Out-Null
Try-Block 'dns_cache' {
    $net.dns_cache = @(Get-DnsClientCache -ErrorAction SilentlyContinue |
        Select-Object -First 300 |
        ForEach-Object { [ordered]@{ name = $_.Entry; type = "$($_.Type)"; data = $_.Data; src = 'Get-DnsClientCache' } })
} | Out-Null
Try-Block 'firewall' {
    $net.firewall = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue |
        ForEach-Object { [ordered]@{ name = $_.Name; enabled = $_.Enabled; inbound = "$($_.DefaultInboundAction)"; src = 'Get-NetFirewallProfile' } })
} | Out-Null
Try-Block 'proxy' {
    $ie = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
    $net.proxy = [ordered]@{ enabled = $ie.ProxyEnable; server = $ie.ProxyServer; bypass = $ie.ProxyOverride; src = 'HKCU Internet Settings' }
} | Out-Null

# ============================================================
# 3. persist：九类持久化面
# ============================================================
Write-Host "  [3/9] 持久化面..."
$persist = [ordered]@{
    services = @(); tasks = @(); run_keys = @(); winlogon = @()
    ifeo = @(); wmi_sub = @(); startup = @(); drivers = @()
}
Try-Block 'services' {
    foreach ($s in (Get-CimInstance Win32_Service)) {
        $persist.services += [ordered]@{
            name = $s.Name; display = $s.DisplayName; state = "$($s.State)"; start = "$($s.StartMode)"
            path = $s.PathName; account = $s.StartName; pid = $s.ProcessId
            src = 'Win32_Service'
        }
    }
} | Out-Null
Try-Block 'tasks' {
    foreach ($t in (Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        $act = @()
        foreach ($a in $t.Actions) {
            # ★ 只对「不在系统目录」的执行体算签名：157 个任务里只有少数命中，代价可控。
            #   用途：让分析器区分「AppData 下的合法软件（如 WPS）」与「AppData 下的落地载荷」。
            $ex = "$($a.Execute)"
            $lx = $ex.ToLower()
            $sig = $null
            if ($lx -and -not ($lx -like "$env:WINDIR\*" -or
                               $lx -like "$env:ProgramFiles\*" -or
                               $lx -like "${env:ProgramFiles(x86)}\*")) {
                $sig = Get-Sig $ex
            }
            $act += [ordered]@{ exec = $a.Execute; args = $a.Arguments; workdir = $a.WorkingDirectory; sig = $sig }
        }
        $trg = @()
        foreach ($x in $t.Triggers) { $trg += "$($x.CimClass.CimClassName)" }
        $persist.tasks += [ordered]@{
            name = $t.TaskName; path = $t.TaskPath; state = "$($t.State)"
            author = "$($t.Author)"; user = "$($t.Principal.UserId)"
            run_level = "$($t.Principal.RunLevel)"
            actions = $act; triggers = $trg
            src = 'Get-ScheduledTask'
        }
    }
    # 附带 Task 目录下文件的修改时间（判断"什么时候被创建的"）
    $persist.tasks_files = @(Get-ChildItem "$env:WINDIR\System32\Tasks" -Recurse -File -ErrorAction SilentlyContinue |
        ForEach-Object { [ordered]@{ file = $_.FullName.Replace("$env:WINDIR\System32\Tasks", ''); mtime = To-Iso $_.LastWriteTime; size = $_.Length } })
} | Out-Null
Try-Block 'run_keys' {
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    foreach ($k in $keys) {
        $props = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
        if ($null -eq $props) { continue }
        foreach ($p in $props.PSObject.Properties) {
            if ($p.Name -like 'PS*') { continue }
            # Run 值可能是「"路径" 参数」或「路径 参数」，先剥出可执行文件路径再算签名
            $rv = "$($p.Value)".Trim()
            $rex = $rv
            if ($rex.StartsWith('"')) {
                $q = $rex.IndexOf('"', 1)
                if ($q -gt 0) { $rex = $rex.Substring(1, $q - 1) } else { $rex = $rex.Trim('"') }
            } else {
                $rex = ($rex -split ' ')[0]
            }
            $rsig = $null
            $rlx = $rex.ToLower()
            if ($rlx -and -not ($rlx -like "$env:WINDIR\*" -or
                                $rlx -like "$env:ProgramFiles\*" -or
                                $rlx -like "${env:ProgramFiles(x86)}\*")) {
                $rsig = Get-Sig $rex
            }
            $persist.run_keys += [ordered]@{ key = $k; name = $p.Name; value = $rv; src = $k; sig = $rsig }
        }
    }
} | Out-Null
Try-Block 'winlogon' {
    $w = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    foreach ($n in 'Shell', 'Userinit', 'Taskman', 'AppSetup', 'VmApplet') {
        if ($w -and $null -ne $w.$n) {
            $persist.winlogon += [ordered]@{ name = $n; value = "$($w.$n)"; src = "HKLM Winlogon\$n" }
        }
    }
    $ai = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' -ErrorAction SilentlyContinue
    if ($ai -and $null -ne $ai.AppInit_DLLs) {
        $persist.winlogon += [ordered]@{ name = 'AppInit_DLLs'; value = "$($ai.AppInit_DLLs)"; src = 'HKLM Windows\AppInit_DLLs' }
    }
} | Out-Null
Try-Block 'ifeo' {
    $base = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    foreach ($sub in (Get-ChildItem $base -ErrorAction SilentlyContinue)) {
        $d = Get-ItemProperty $sub.PSPath -ErrorAction SilentlyContinue
        if ($d -and ($null -ne $d.Debugger -or $null -ne $d.VerifierDlls)) {
            $persist.ifeo += [ordered]@{ exe = $sub.PSChildName; debugger = "$($d.Debugger)"; verifier = "$($d.VerifierDlls)"; src = $sub.PSPath }
        }
    }
} | Out-Null
Try-Block 'wmi_sub' {
    foreach ($f in (Get-CimInstance -Namespace root\subscription -ClassName __EventFilter -ErrorAction SilentlyContinue)) {
        $persist.wmi_sub += [ordered]@{ kind = 'filter'; name = $f.Name; query = $f.Query; src = 'root\subscription __EventFilter' }
    }
    foreach ($c in (Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue)) {
        $persist.wmi_sub += [ordered]@{ kind = "consumer:$($c.CimClass.CimClassName)"; name = $c.Name; query = "$($c.CommandLineTemplate) $($c.ScriptText) $($c.ExecutablePath)"; src = 'root\subscription __EventConsumer' }
    }
} | Out-Null
Try-Block 'startup' {
    $dirs = @("$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
              "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup")
    foreach ($d in $dirs) {
        Get-ChildItem $d -File -ErrorAction SilentlyContinue | ForEach-Object {
            $persist.startup += [ordered]@{ file = $_.FullName; mtime = To-Iso $_.LastWriteTime; size = $_.Length; sha256 = Get-Sha256 $_.FullName; src = $d }
        }
    }
} | Out-Null
Try-Block 'drivers' {
    foreach ($s in (Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue)) {
        $lp = "$($s.PathName)".ToLower()
        if ($lp -and -not ($lp -like "$env:WINDIR\system32\drivers\*")) {
            $persist.drivers += [ordered]@{ name = $s.Name; state = "$($s.State)"; start = "$($s.StartMode)"; path = $s.PathName; src = 'Win32_SystemDriver（仅非标准目录）' }
        }
    }
} | Out-Null

# ============================================================
# 4. acct：账户与登录
# ============================================================
Write-Host "  [4/9] 账户..."
$acct = [ordered]@{ users = @(); admins = @(); rdp_enabled = $null }
Try-Block 'users' {
    foreach ($u in (Get-LocalUser -ErrorAction SilentlyContinue)) {
        $acct.users += [ordered]@{
            name = $u.Name; enabled = $u.Enabled; last_logon = To-Iso $u.LastLogon
            pwd_last_set = To-Iso $u.PasswordLastSet; desc = $u.Description
            src = 'Get-LocalUser'
        }
    }
    foreach ($g in (Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue)) {
        $acct.admins += [ordered]@{ name = "$($g.Name)"; type = "$($g.ObjectClass)"; src = 'Get-LocalGroupMember Administrators' }
    }
    $rdp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue
    $acct.rdp_enabled = ($rdp.fDenyTSConnections -eq 0)
} | Out-Null

# ============================================================
# 5. av：Defender 状态与排除项（攻击者常加排除）
# ============================================================
Write-Host "  [5/9] 安全软件..."
$av = [ordered]@{ defender = $null; exclusions = $null; threats = @() }
Try-Block 'defender' {
    $s = Get-MpComputerStatus -ErrorAction Stop
    $av.defender = [ordered]@{
        rtp_enabled = $s.RealTimeProtectionEnabled
        av_enabled  = $s.AntivirusEnabled
        sig_age_days = $s.AntivirusSignatureAge
        tamper      = $s.IsTamperProtected
        src         = 'Get-MpComputerStatus'
    }
    $p = Get-MpPreference -ErrorAction Stop
    $av.exclusions = [ordered]@{
        paths = @($p.ExclusionPath); processes = @($p.ExclusionProcess); extensions = @($p.ExclusionExtension)
        src = 'Get-MpPreference'
    }
    $av.threats = @(Get-MpThreatDetection -ErrorAction SilentlyContinue |
        Select-Object -First 30 |
        ForEach-Object { [ordered]@{ time = To-Iso $_.InitialDetectionTime; id = $_.ThreatID; resources = @($_.Resources); src = 'Get-MpThreatDetection' } })
} | Out-Null

# ============================================================
# 6. files：落地区域近期文件（含哈希）
# ============================================================
Write-Host "  [6/9] 落地文件..."
$files = @()
$filesBag = New-Object System.Collections.ArrayList
Try-Block 'files' {
    # ★ 盲区修正（2026-10-22 靶机实战）：原清单漏了两类高频落地点 ——
    #   ① AppData 根目录（C:\Users\<u>\AppData）：payload 常直接丢在这里，如 systems.bat；
    #   ② 用户目录下的**非标准一级子目录**：如 C:\Users\<u>\<非标准子目录>\（本例挖矿本体就在这）。
    #   原清单只扫 AppData\Roaming / LocalAppData，这两类都扫不到。
    $dirs = @("$env:WINDIR\Temp", "$env:ProgramData", "$env:APPDATA", "$env:LOCALAPPDATA",
              "$env:PUBLIC", "$env:USERPROFILE\Downloads", "$env:WINDIR\Tasks",
              (Split-Path $env:APPDATA))
    $stdUser = @('appdata', 'desktop', 'documents', 'downloads', 'music', 'pictures', 'videos',
                 'onedrive', 'favorites', 'links', 'saved games', 'searches', 'contacts',
                 '3d objects', '.ssh', '.config', '.cache', '.vscode', '.gitconfig')
    $userDirs = @()
    foreach ($ud in (Get-ChildItem $env:USERPROFILE -Directory -ErrorAction SilentlyContinue)) {
        if ($stdUser -notcontains $ud.Name.ToLower()) {
            $dirs += $ud.FullName
            $userDirs += $ud.FullName
        }
    }
    if ($ExcludeDirs.Count -gt 0) {
        $ex = $ExcludeDirs | ForEach-Object { $_.TrimEnd('\').ToLower() }
        $before = $dirs.Count
        $dirs = @($dirs | Where-Object { $ex -notcontains $_.TrimEnd('\').ToLower() })
        $userDirs = @($userDirs | Where-Object { $ex -notcontains $_.TrimEnd('\').ToLower() })
        Write-Host ("[ir-collect] 已排除 {0} 个目录（-ExcludeDirs）" -f ($before - $dirs.Count))
    }
    # ★ 先公示再采集：让人在按回车之前就知道会读哪些目录（加白有依据、出事能解释）
    Write-Host ("[ir-collect] 本次将扫描 {0} 个目录（其中用户主目录下 {1} 个）" -f $dirs.Count, $userDirs.Count)
    if (-not $HashUserDirs) {
        Write-Host "[ir-collect] 非标准用户目录内的文件**只记元数据、不算哈希**（需哈希请加 -HashUserDirs）"
    }
    $seen = @{}
    foreach ($d in $dirs) {
        if (-not (Test-Path $d)) { continue }
        Get-ChildItem $d -File -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending | Select-Object -First 40 | ForEach-Object {
                $key = $_.FullName.ToLower()
                if ($seen.ContainsKey($key)) { return }
                $seen[$key] = 1
                $fHash = $null; $fSig = $null
                # ★ 盲区修正：可执行类型不受 50MB 限制 —— 实测 66MB 的入口安装包因阈值被跳过哈希，
                #   而"入口证据的哈希"恰恰是最需要的那一条。上限放到 512MB 防止极端情况拖垮采集。
                $isExecType = $_.Extension -in '.exe', '.dll', '.sys', '.ps1', '.bat', '.cmd', '.scr', '.vbs', '.js', '.com', '.msi'
                $sizeLimit = 50MB
                if ($isExecType) { $sizeLimit = 512MB }
                # ★ 用户在非标准用户目录下 ⇒ 默认不读内容（见 param 注释）
                $inUserDir = $userDirs -contains $d
                $hashOk = (-not $SkipHash) -and ((-not $inUserDir) -or $HashUserDirs)
                $hashSkipReason = $null
                if (-not $hashOk) { $hashSkipReason = 'user-dir-default' }
                elseif ($_.Length -ge $sizeLimit) { $hashSkipReason = 'over-size-limit' }
                elseif ($_.Length -lt $sizeLimit) { $fHash = Get-Sha256 $_.FullName }
                if ($isExecType -and $hashOk) { $fSig = Get-Sig $_.FullName }
                [void]$filesBag.Add([ordered]@{
                    path = $_.FullName; size = $_.Length; mtime = To-Iso $_.LastWriteTime
                    ctime = To-Iso $_.CreationTime
                    ext = $_.Extension
                    sha256 = $fHash
                    sig = $fSig
                    # ★ 空哈希必须写明原因，否则读者会把"没算"误判成"采集失败"
                    hash_skipped_reason = $hashSkipReason
                    src = "Get-ChildItem $d（最近 40 个）"
                })
            }
    }
} | Out-Null

# ============================================================
# 7. evtx：关键事件（按 ID 拉，取最近 N 条）
# ============================================================
Write-Host "  [7/9] 事件日志..."
$evtx = [ordered]@{ items = @(); channels = @(); coverage = @();
              query_mode = 'id-date-bucket'; hard_cap_hit = @() }
Try-Block 'evtx' {
    # ★ v2.10.94 (V-1595 / V-938 复发)：旧实现把 14 个 Security ID 塞进一个
    #   -MaxEvents 25，攻击日 212 条 4624 + 大量 4672 吃光上限，
    #   4720（账户创建）/ 4732（提权）/ 4625（失败登录）**一条都采不到**，
    #   采集 JSON 却看起来「95 条事件，采得很全」。改为三个动作：
    #     ① 每个日志一次取回全量（-MaxEvents = 硬上限 20000，命中就显式声明）
    #     ② Get-BucketedEvents 按 (Id, 日期) 分桶，每桶最新/最早各 N 条
    #     ③ coverage 逐桶写真值 / 保留 / 是否截断 ⇒ 「假零」可被机器发现
    #   ★ v2.10.96 (P108/V-1601)：补 4727/4728/4729（全局组）/ 4733（本地组移除）/
    #     4756/4757（通用组）——成员机不产生这些 ID（无害），**域控上组变更只出这几个**；
    #     文档 §10.4 早已写明「只监控 4732/4733 会漏掉全部全局组与通用组变更」，
    #     属「文档写了、调用点 0」（V-759/A279），故在此接线并加一致性门禁 H-56。
    $want = @(
        @{ log = 'Security'; ids = @(4624, 4625, 4672, 4688, 4697, 4698, 4699, 4702, 4720, 4726, 4727, 4728, 4729, 4732, 4733, 4738, 4740, 4756, 4757, 1102); perBucket = 25; hardCap = 20000 },
        @{ log = 'System'; ids = @(7045, 7040, 7036, 104); perBucket = 15; hardCap = 20000 },
        @{ log = 'Microsoft-Windows-PowerShell/Operational'; ids = @(4103, 4104); perBucket = 15; hardCap = 20000 },
        @{ log = 'Microsoft-Windows-TaskScheduler/Operational'; ids = @(106, 129, 200, 201); perBucket = 15; hardCap = 20000 },
        @{ log = 'Microsoft-Windows-Windows Defender/Operational'; ids = @(1116, 1117, 5001, 5007); perBucket = 15; hardCap = 20000 },
        @{ log = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; ids = @(21, 22, 25); perBucket = 15; hardCap = 20000 }
    )
    $bag = New-Object System.Collections.ArrayList
    $cBag = New-Object System.Collections.ArrayList
    foreach ($w in $want) {
        try {
            $all = @(Get-WinEvent -FilterHashtable @{ LogName = $w.log; Id = $w.ids } -MaxEvents $w.hardCap -ErrorAction Stop)
        } catch { continue }   # 日志不存在或无该 ID 都走这里，不算错误
        if ($all.Count -ge $w.hardCap) {
            [void]$cBag.Add([ordered]@{ kind = 'hard_cap_hit'; log = $w.log; cap = $w.hardCap;
                note = '★ 已触及硬上限，可能仍有更早事件未覆盖 ⇒ 不得据此判「不存在」' })
        }
        $b = Get-BucketedEvents -Events $all -PerBucket $w.perBucket
        foreach ($c in $b.Coverage) {
            [void]$cBag.Add([ordered]@{ kind = 'bucket'; log = $w.log; id = $c.id; date = $c.date;
                truth = $c.truth; kept = $c.kept; truncated = $c.truncated;
                oldest = $c.oldest; newest = $c.newest })
        }
        foreach ($e in $b.Events) {
            $msg = "$($e.Message)"
            if ($msg.Length -gt 600) { $msg = $msg.Substring(0, 600) }
            [void]$bag.Add([ordered]@{
                log = $w.log; id = $e.Id; time = To-Iso $e.TimeCreated
                provider = $e.ProviderName; level = "$($e.LevelDisplayName)"
                msg = ($msg -replace '\s+', ' ')
                src = "Get-WinEvent $($w.log) Id=$($e.Id) bucket=$($e.TimeCreated.ToString('yyyy-MM-dd'))"
            })
        }
    }
    $evtx.items = $bag.ToArray()
    $evtx.coverage = $cBag.ToArray()
    # v2.10.95 / V-1599：触顶记录同时写进顶层字段，不再恒为空数组
    $evtx.hard_cap_hit = @(Get-CapHits -Coverage $cBag.ToArray())
    # ★ 禁止用 Select-Object -First 掐断 Get-WinEvent -ListLog * 的管道（实测 2026-10-22）：
    #   PS5.1 下上游被掐断会抛 "The pipeline has been stopped."，异常逃出 try/catch，
    #   整个进程以 0x80070366 退出，后面的块与 JSON 全部丢失。改为取全量后内存截取。
    $allLogs = @()
    try { $allLogs = @(Get-WinEvent -ListLog * -ErrorAction SilentlyContinue) }
    catch { Add-Err 'evtx.channels' $_.Exception.Message }
    $hitLogs = @($allLogs | Where-Object { $_.RecordCount -gt 0 } | Sort-Object RecordCount -Descending)
    $nLog = [Math]::Min(60, $hitLogs.Count)
    $chans = @()
    for ($i = 0; $i -lt $nLog; $i++) {
        $chans += [ordered]@{ name = $hitLogs[$i].LogName; records = $hitLogs[$i].RecordCount; enabled = $hitLogs[$i].IsEnabled }
    }
    $evtx.channels = $chans
} | Out-Null

# ============================================================
# 8. prefetch / shimcache 位置探测（只报存在性与数量，不解析）
# ============================================================
Write-Host "  [8/9] 执行痕迹载体..."
$trace = [ordered]@{ prefetch = $null; prefetch_count = 0; prefetch_readable = $null
                     amcache = $false; srum = $false; usn = $null }
Try-Block 'trace' {
    $pf = "$env:WINDIR\Prefetch"
    $trace.prefetch = Test-Path-Safe $pf
    if ($trace.prefetch -eq $true) {
        # ★ 必须区分「目录真的空」与「没权限读」：非管理员读 Prefetch 会 Access denied，
        #   若把 count 记成 0，分析侧会误判成"痕迹被清理（反取证）"。
        try {
            $pfFiles = @(Get-ChildItem $pf -Filter *.pf -ErrorAction Stop)
            $trace.prefetch_readable = $true
            $trace.prefetch_count = $pfFiles.Count
            $trace.prefetch_recent = @($pfFiles |
                Sort-Object LastWriteTime -Descending | Select-Object -First 25 |
                ForEach-Object { [ordered]@{ name = $_.Name; mtime = To-Iso $_.LastWriteTime } })
        } catch {
            $trace.prefetch_readable = $false
            Add-Err 'prefetch' ("读取 Prefetch 失败（多为权限不足，非管理员无法读 C:\Windows\Prefetch）：" + $_.Exception.Message)
        }
    }
    $trace.amcache = Test-Path-Safe "$env:WINDIR\AppCompat\Programs\Amcache.hve"
    $trace.srum = Test-Path-Safe "$env:WINDIR\System32\sru\SRUDB.dat"
    $trace.enable_prefetcher = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters' -ErrorAction SilentlyContinue).EnablePrefetcher
} | Out-Null

# ============================================================
# 9. 收尾：写 JSON + ZIP
# ============================================================
Write-Host "  [9/9] 写出..."
$meta.errors = @($Script:ERRORS)
# ★ 回填：块内通过 ArrayList.Add 收集的元素
$proc = @($procBag)
$files = @($filesBag)
$result = [ordered]@{
    meta       = $meta
    sys        = $sys
    proc       = $proc
    net        = $net
    persist    = $persist
    acct       = $acct
    av         = $av
    files      = $files
    evtx       = $evtx
    trace      = $trace
    elapsed_s  = [math]::Round(((Get-Date) - $Script:START).TotalSeconds, 1)
}

if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$ts = (Get-Date).ToString('yyyyMMdd_HHmmss')
$jsonPath = Join-Path $OutDir ("ir_{0}_{1}.json" -f $env:COMPUTERNAME, $ts)

($result | ConvertTo-Json -Depth 8 -Compress:$false) | Out-File -LiteralPath $jsonPath -Encoding UTF8

$sizeKB = [math]::Round((Get-Item $jsonPath).Length / 1KB, 1)
Write-Host ""
Write-Host "采集完成：$jsonPath （$sizeKB KB，耗时 $($result.elapsed_s) 秒）" -ForegroundColor Green
# PS 不允许在二元运算符（-f）之前换行，先算好数组再单行格式化
$counts = @(
    @($proc).Count, @($net.tcp).Count, @($persist.services).Count, @($persist.tasks).Count,
    @($persist.run_keys).Count, @($files).Count, @($evtx.items).Count, @($Script:ERRORS).Count
)
Write-Host ("  进程 {0} · TCP {1} · 服务 {2} · 任务 {3} · Run键 {4} · 文件 {5} · 事件 {6} · 采集器自身错误 {7}" -f $counts) -ForegroundColor Cyan
if (@($Script:ERRORS).Count -gt 0) {
    Write-Host "  ★ 有采集失败块（见 json 的 meta.errors），分析时需按'未采到'而非'不存在'处理" -ForegroundColor Yellow
    $Script:ERRORS | Select-Object -First 8 | ForEach-Object { Write-Host ("    - {0}: {1}" -f $_.where, $_.msg.Substring(0, [Math]::Min(90, $_.msg.Length))) }
}
Write-Host ""
Write-Host "下一步：python scripts/ir_analyze_win.py <采集.json> --md 报告.md" -ForegroundColor Cyan
Write-Host "       再出攻击链图：python scripts/attack_path_diagram.py spec.json --out 报告.svg" -ForegroundColor Cyan
Write-Host "★ 交付前必跑（全场景通用）：python scripts/delivery_gate.py <现场证据目录>" -ForegroundColor Cyan
Write-Host "  → 内部真调 report_gate.py 并写 gate_result.json；退 0 才允许交付。" -ForegroundColor Cyan

# 成功判据是「JSON 已写出」；块级失败都在 meta.errors 里，不让引擎的 $Error 决定退出码
exit 0
