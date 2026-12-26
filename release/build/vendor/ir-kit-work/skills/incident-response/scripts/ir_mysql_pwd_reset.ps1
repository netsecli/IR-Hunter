#requires -Version 5.1
<#
.SYNOPSIS
    MySQL 管理口令（root）重置 / 免认证现场恢复（默认只读自检，不做任何变更）
.DESCRIPTION
    场景一：应急响应中需要用 root 操作数据库，但 root 口令未知或已在面板里"半公开"，
            需要重置为一个符合复杂度要求的新口令。
    场景二：发现实例处于 skip-grant-tables（免认证）状态 —— 任何口令、甚至空口令都能连，
            需要撤参数并正常重启恢复授权表。

    判据来源：本包 V-673 ~ V-677（2026-10-23 真机实测 · Server 2019 + phpStudy 5.7）
    ★ 五条硬约束（照做才不出事）：
      1. 判"是否免认证"只能看 CURRENT_USER() 是否返回 skip-grants 伪身份（V-674）；
         5.7 没有 @@skip_grant_tables 这个变量，SHOW VARIABLES 也查不到。
      2. 「连上了」≠「口令正确」—— 免认证下任意口令都能连，认证结论必须靠
         PASSWORD() 与 mysql.user 表内哈希比对（V-675）。
      3. 停库判据是「3306 监听数归零」，不是进程数（V-676）。
      4. phpStudy 类一体环境下 mysqld 由面板守护进程拉起，不是 Windows 服务；
         不停守护，停库/改配置/起库全线失效（V-677）。
      5. 本流程有「暴露窗口」：一旦中断，库就停在免认证状态。所以入口必须自检、
         动作必须包在 try/finally 里、my.ini 必须字节级备份（V-673）。

.PARAMETER CheckOnly
    只读自检（默认行为）。会输出：监听数 / mysqld 与守护进程 / my.ini 参数残留 / CURRENT_USER。
.PARAMETER Execute
    真正执行。不加则全程 DryRun，只打印将要做什么。
.PARAMETER RestoreOnly
    只做现场恢复（撤 skip-grant 参数 + 正常重启 + 复验），不改任何口令。
.PARAMETER NewPassword
    新口令。不给则从环境变量 IR_MYSQL_NEW_PWD 读取，再没有就交互式安全读取。
    ★ 不要把它写在命令行历史里 —— 交互读取或环境变量都行，本脚本不落盘、日志只打掩码。
.PARAMETER Port
    MySQL 端口，默认 3306。
.PARAMETER IniPath
    my.ini 路径；不给则从 mysqld 命令行 --defaults-file 提取，再不行常见路径探测。
.PARAMETER StopTimeoutSec
    等待端口释放 / 恢复的超时秒数，默认 30。
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\ir_mysql_pwd_reset.ps1
    # 只读自检：先看清现场，再决定动不动手

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\ir_mysql_pwd_reset.ps1 -Execute -RestoreOnly
    # 已处于免认证状态的现场恢复（最常见）

.EXAMPLE
    $env:IR_MYSQL_NEW_PWD = '<新口令>'
    powershell -NoProfile -ExecutionPolicy Bypass -File .\ir_mysql_pwd_reset.ps1 -Execute
    Remove-Item Env:\IR_MYSQL_NEW_PWD
.NOTES
    实测状态：本脚本是**按实测流程重写的修正版**。其 `-Execute` 全链**尚未在靶机端到端跑过** ——
              2026-10-23 的三阶段 PASS 是**人工按同样步骤逐条执行**的结果（见手册第九章 9.7）。
              首次使用请先 `-CheckOnly` 核对五项现场事实，再用 `-RestoreOnly` 试一遍恢复路径（不碰口令），
              最后才 `-Execute` 改口令。**别把未跑过的路径当已验证的路径用。**
    适用：MySQL 5.7（含 MariaDB 10.1 早期版本需要人工确认）。
    不适用：MySQL 8.0 —— 没有 password() 函数，且 skip-grant 下不允许运行时改口令（V-674）。
    不做：不同步管理面板里保存的连接凭据。改完 root 口令后面板可能连不上库，
          这是 V-671（先改被依赖方、再改引用方）的另一半，须人工在面板里更新。
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$Execute,
    [switch]$RestoreOnly,
    [string]$NewPassword = "",
    [int]$Port = 3306,
    [string]$IniPath = "",
    [int]$StopTimeoutSec = 30
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$ts = (Get-Date).ToString('yyyyMMdd_HHmmss')
$WorkDir = Join-Path $env:WINDIR "Temp\ir_mysqlreset_$ts"
$LOG = Join-Path $WorkDir "mysqlreset_$ts.log"
$MODE = if ($Execute) { 'EXECUTE' } else { 'DRYRUN' }
if (-not $CheckOnly -and -not $Execute) { $CheckOnly = $true }

if (-not (Test-Path -LiteralPath $WorkDir)) {
    New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
}

# ---------------------------------------------------------------- 基础设施

function Say {
    param([string]$Msg, [string]$Color = 'Gray')
    $line = "[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $Msg
    Write-Host $line -ForegroundColor $Color
    Add-Content -LiteralPath $LOG -Value $line -Encoding UTF8
}

function Mask {
    param([string]$S)
    if ([string]::IsNullOrEmpty($S)) { return '(空)' }
    return ('*' * $S.Length) + " (len=$($S.Length))"
}

function Step {
    param([string]$No, [string]$Desc, [scriptblock]$Action)
    Say "[$No] $Desc" 'Cyan'
    if (-not $Execute) {
        Say "      DRYRUN 跳过（加 -Execute 才执行）" 'Yellow'
        return $null
    }
    return (& $Action)
}

function Get-ListenCount {
    param([int]$P = 3306)
    try {
        $c = @(Get-NetTCPConnection -LocalPort $P -State Listen -ErrorAction Stop)
        return $c.Count
    } catch {
        $n = (netstat -ano -p TCP | Select-String -Pattern ":$P\s+\S+\s+LISTENING")
        if ($null -eq $n) { return 0 }
        return @($n).Count
    }
}

function Get-MysqldProcs {
    return @(Get-Process -Name mysqld -ErrorAction SilentlyContinue)
}

function Resolve-MysqlClient {
    if ($script:MySqlBinDir) {
        $p = Join-Path $script:MySqlBinDir 'mysql.exe'
        if (Test-Path -LiteralPath $p) { return $p }
    }
    $c = Get-Command mysql.exe -ErrorAction SilentlyContinue
    if ($c) { return $c.Source }
    return $null
}

function Resolve-MysqldExe {
    if ($script:MySqlBinDir) {
        $p = Join-Path $script:MySqlBinDir 'mysqld.exe'
        if (Test-Path -LiteralPath $p) { return $p }
    }
    $c = Get-Command mysqld.exe -ErrorAction SilentlyContinue
    if ($c) { return $c.Source }
    return $null
}

function Invoke-MySql {
    param(
        [string]$User = 'root',
        [string]$Pwd = '',
        [string]$Sql,
        [int]$P = 3306
    )
    $exe = Resolve-MysqlClient
    if (-not $exe) { return @{ ok = $false; out = 'mysql.exe 未找到，无法执行 SQL'; code = -1 } }
    $old = $env:MYSQL_PWD
    try {
        if ([string]::IsNullOrEmpty($Pwd)) { Remove-Item Env:\MYSQL_PWD -ErrorAction SilentlyContinue }
        else { $env:MYSQL_PWD = $Pwd }
        $out = & $exe --protocol=TCP -h 127.0.0.1 -P $P -u $User -N -B -e $Sql 2>&1
        $code = $LASTEXITCODE
        return @{ ok = ($code -eq 0); out = (($out | ForEach-Object { "$_" }) -join "`n"); code = $code }
    } finally {
        if ($null -eq $old) { Remove-Item Env:\MYSQL_PWD -ErrorAction SilentlyContinue }
        else { $env:MYSQL_PWD = $old }
    }
}

function Test-SkipGrant {
    <# 返回 @{skip=$true/false; who='...'; raw='...'}
       ★ 判据 V-674：唯一可靠标志是 CURRENT_USER() 返回 skip-grants 伪身份；
       用空口令尝试即可 —— 免认证下必然成功，正常状态下必然 1045。 #>
    $r = Invoke-MySql -User 'root' -Pwd '' -Sql 'SELECT CURRENT_USER();' -P $Port
    $who = ($r.out -split "`n" | Where-Object { $_.Trim() -ne '' } | Select-Object -First 1)
    $isSkip = ($who -match 'skip-grants')
    return @{ skip = $isSkip; who = "$who"; ok = $r.ok; raw = $r.out; code = $r.code }
}

# ---------------------------------------------------------------- my.ini 读写（保留原编码）

function Read-IniText {
    <# 返回 @{Text=...; Enc='utf8bom'|'utf8'|'gbk'|'latin1'}
       ★ 不转码是硬要求：my.ini 常见 GBK（中文注释 / 中文安装路径），
       用 UTF8 读再写回会把注释写坏、中文路径失效（详见手册第九章）。 #>
    param([string]$Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        $e = New-Object System.Text.UTF8Encoding($true)
        return @{ Text = $e.GetString($bytes, 3, $bytes.Length - 3); Enc = 'utf8bom' }
    }
    # GBK：靠「解出来再编回去必须逐字节相同」自证，避免误判
    try {
        $e = [System.Text.Encoding]::GetEncoding(936)
        $t = $e.GetString($bytes)
        if ([Convert]::ToBase64String($e.GetBytes($t)) -eq [Convert]::ToBase64String($bytes)) {
            return @{ Text = $t; Enc = 'gbk' }
        }
    } catch { }
    try {
        $e = New-Object System.Text.UTF8Encoding($false, $true)
        $t = $e.GetString($bytes)
        return @{ Text = $t; Enc = 'utf8' }
    } catch { }
    $e = [System.Text.Encoding]::GetEncoding(28591)
    return @{ Text = $e.GetString($bytes); Enc = 'latin1' }
}

function Write-IniText {
    param([string]$Path, [string]$Text, [string]$Enc)
    switch ($Enc) {
        'utf8bom' {
            $e = New-Object System.Text.UTF8Encoding($true)
            $body = $e.GetPreamble() + $e.GetBytes($Text)
        }
        'utf8' { $body = (New-Object System.Text.UTF8Encoding($false)).GetBytes($Text) }
        'gbk' { $body = [System.Text.Encoding]::GetEncoding(936).GetBytes($Text) }
        default { $body = [System.Text.Encoding]::GetEncoding(28591).GetBytes($Text) }
    }
    [System.IO.File]::WriteAllBytes($Path, $body)
}

function Get-IniSha {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return '(missing)' }
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

function Set-SkipGrantParam {
    <# 在 [mysqld] 段首插入 skip-grant-tables；已存在则不重复插 #>
    param([string]$Path)
    $r = Read-IniText -Path $Path
    $t = $r.Text
    if ($t -match '(?im)^\s*skip-grant-tables\s*$') {
        Say "      my.ini 已含 skip-grant-tables，无需重复写入（编码=$($r.Enc)）" 'Yellow'
        return $r.Enc
    }
    $lines = $t -split "`r?`n"
    $idx = -1
    for ($i = 0; $i -lt $lines.Length; $i++) {
        if ($lines[$i] -match '^\s*\[\s*mysqld\s*\]\s*$') { $idx = $i; break }
    }
    if ($idx -lt 0) { throw "my.ini 中找不到 [mysqld] 段，拒绝盲写参数" }
    $new = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $lines.Length; $i++) {
        $new.Add($lines[$i])
        if ($i -eq $idx) { $new.Add('skip-grant-tables') }
    }
    Write-IniText -Path $Path -Text ($new -join "`r`n") -Enc $r.Enc
    Say "      已写入 skip-grant-tables（保留原编码 $($r.Enc)）" 'Green'
    return $r.Enc
}

function Get-Guardian {
    <# ★ 判据 V-677：一体环境里 mysqld 由面板守护进程拉起。
       识别方法（不硬编码进程名）：停掉 mysqld 后观察是否有新实例出现，
       有新实例就取它的父进程 —— 那个才是真正的守护者。 #>
    param([int]$WaitSec = 8)
    $before = (Get-MysqldProcs | Select-Object -ExpandProperty Id) -join ','
    foreach ($p in Get-MysqldProcs) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    $deadline = (Get-Date).AddSeconds($WaitSec)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 700
        $now = Get-MysqldProcs
        if ($now.Count -gt 0) {
            $newPid = ($now | Select-Object -First 1).Id
            $ci = Get-CimInstance Win32_Process -Filter "ProcessId=$newPid" -ErrorAction SilentlyContinue
            $ppid = $ci.ParentProcessId
            $guard = Get-Process -Id $ppid -ErrorAction SilentlyContinue
            return @{ detected = $true; pid = $ppid; name = $(if ($guard) { $guard.ProcessName } else { 'unknown' }); mysqldPid = $newPid; before = $before }
        }
    }
    return @{ detected = $false; before = $before }
}

function Start-MysqlInstance {
    <# 起库：优先服务（服务名含 mysql），否则直接起 mysqld 进程 #>
    param([string]$Ini)
    $svc = Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'mysql' -and $_.Status -eq 'Stopped' } | Select-Object -First 1
    if ($svc) {
        try { Start-Service -Name $svc.Name -ErrorAction Stop; Say "      已 Start-Service $($svc.Name)" }
        catch { Say "      Start-Service 失败：$($_.Exception.Message)" 'Yellow' }
        return
    }
    $exe = Resolve-MysqldExe
    if (-not $exe) { throw "找不到 mysqld.exe，无法起库" }
    $sp = @()
    if ($Ini) { $sp += "--defaults-file=$Ini" }
    Start-Process -FilePath $exe -ArgumentList $sp -WindowStyle Hidden | Out-Null
    Say "      已启动 mysqld：$exe $($sp -join ' ')"
}

function Wait-Listen {
    param([int]$Target = 1, [int]$TimeoutSec = 30, [bool]$AtLeast = $true)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $n = Get-ListenCount -P $Port
        if ($AtLeast -and $n -ge $Target) { return $n }
        if (-not $AtLeast -and $n -le $Target) { return $n }
        Start-Sleep -Milliseconds 800
    }
    return (Get-ListenCount -P $Port)
}

# ---------------------------------------------------------------- 现场信息

function Show-Scene {
    Say "=========== 现场信息 ===========" 'White'
    $n = Get-ListenCount -P $Port
    Say ("  3306 监听数        : {0}" -f $n)

    $procs = Get-MysqldProcs
    Say ("  mysqld 进程        : {0}" -f $(if ($procs.Count) { ($procs | ForEach-Object { "$($_.Id)@$($_.StartTime.ToString('HH:mm:ss'))" }) -join ' ' } else { '无' }))

    $svc = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'mysql' })
    if ($svc.Count -gt 0) {
        $names = ($svc | ForEach-Object { "$($_.Name)=$($_.Status)" }) -join ', '
        Say ("  MySQL 服务         : {0}" -f $names)
    } else {
        Say "  MySQL 服务         : 无（mysqld 是裸进程 -> 有守护者，见 V-677）" 'Yellow'
    }

    foreach ($p in $procs) {
        $ci = Get-CimInstance Win32_Process -Filter "ProcessId=$($p.Id)" -ErrorAction SilentlyContinue
        if ($ci) { Say ("  mysqld cmdline     : {0}" -f $ci.CommandLine) }
    }

    # my.ini 定位
    $ini = $IniPath
    if (-not $ini) {
        foreach ($p in $procs) {
            $ci = Get-CimInstance Win32_Process -Filter "ProcessId=$($p.Id)" -ErrorAction SilentlyContinue
            if ($ci -and $ci.CommandLine -match '--defaults-file=("?)([^"\s]+)\1') { $ini = $Matches[2]; break }
        }
    }
    if (-not $ini) {
        foreach ($cand in @(
                'C:\phpstudy_pro\Extensions\MySQL5.7.26\my.ini',
                'D:\phpstudy_pro\Extensions\MySQL5.7.26\my.ini',
                'C:\phpStudy\MySQL\my.ini',
                'C:\ProgramData\MySQL\MySQL Server 5.7\my.ini')) {
            if (Test-Path -LiteralPath $cand) { $ini = $cand; break }
        }
    }
    if ($ini -and (Test-Path -LiteralPath $ini)) {
        $r = Read-IniText -Path $ini
        $hasParam = ($r.Text -match '(?im)^\s*skip-grant-tables\s*$')
        Say ("  my.ini             : {0}" -f $ini)
        Say ("  my.ini 编码/大小   : {0} / {1} B / SHA256 {2}" -f $r.Enc, (Get-Item -LiteralPath $ini).Length, (Get-IniSha -Path $ini).Substring(0, 16))
        Say ("  含 skip-grant 参数 : {0}" -f $(if ($hasParam) { '★ 是（磁盘上有残留）' } else { '否' })) $(if ($hasParam) { 'Red' } else { 'Green' })
    } else {
        Say "  my.ini             : 未定位（可用 -IniPath 指定）" 'Yellow'
    }
    $script:ResolvedIni = $ini

    # 认证态
    $t = Test-SkipGrant
    if ($t.ok -and $t.skip) {
        Say ("  CURRENT_USER()     : {0}" -f $t.who) 'Red'
        Say "  ★★ 实例处于 skip-grant-tables 免认证状态：任何人可无口令取得全部权限" 'Red'
    } elseif ($t.ok) {
        Say ("  CURRENT_USER()     : {0}（授权表生效）" -f $t.who) 'Green'
    } else {
        Say ("  空口令探测         : 被拒 / 无法连接（code={0}）" -f $t.code)
        Say ("      {0}" -f ($t.raw -replace "`n", ' ')) 'DarkGray'
        Say "      这只能说明「空口令不可用」，不等于口令正确（V-675）" 'Yellow'
    }
    Say "================================" 'White'
    return @{ listen = $n; skip = $t.skip; ini = $ini }
}

# ---------------------------------------------------------------- 主流程

Say "MySQL root 口令重置 / 免认证恢复  模式=$MODE  端口=$Port" 'White'
Say "日志：$LOG"
if ($Execute) {
    Say "★★ 即将对生产实例做变更：停库 → 改配置 → 起库。确保已获授权且有备份。" 'Red'
}

$scene = Show-Scene

if ($CheckOnly -and -not $Execute) {
    Say ""
    Say "只读自检完成。要做变更请加 -Execute（恢复现场再加 -RestoreOnly）。" 'White'
    Write-Host "★ 交付前必跑（全场景通用）：python scripts/delivery_gate.py <现场证据目录>" -ForegroundColor Cyan
    Write-Host "  → 内部真调 report_gate.py 并写 gate_result.json；退 0 才允许交付。" -ForegroundColor Cyan
    Write-Host "  → 缺攻击链图先跑：python scripts/attack_path_diagram.py spec.json --out <报告同名>.svg" -ForegroundColor Cyan
    if ($scene.skip) { Say "★ 当前已是免认证状态，优先执行： -Execute -RestoreOnly" 'Red' }
    return
}

# 口令准备
if (-not $RestoreOnly -and -not $NewPassword) {
    if ($env:IR_MYSQL_NEW_PWD) { $NewPassword = $env:IR_MYSQL_NEW_PWD }
    elseif ($Execute) {
        $sec = Read-Host -AsSecureString "输入 root 新口令（不回显、不落盘）"
        $NewPassword = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
            [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
    }
}
if (-not $RestoreOnly -and $NewPassword) {
    Say ("新口令：{0}" -f (Mask $NewPassword))
}

$backup = $null
$guardPid = $null
$guardName = $null
$hadBackup = $false
$iniShaBefore = $null
$failed = $false

try {
    if (-not $script:ResolvedIni) { throw "my.ini 未定位，拒绝盲操作（用 -IniPath 指定）" }
    $ini = $script:ResolvedIni
    $iniShaBefore = Get-IniSha -Path $ini

    # [1] 备份（字节级 —— 恢复时直接覆盖，彻底绕开编码问题）
    Step '1' "备份 my.ini（字节级）到 $WorkDir" {
        $script:backup = Join-Path $WorkDir 'my.ini.bak'
        Copy-Item -LiteralPath $ini -Destination $script:backup -Force
        $script:hadBackup = $true
        Say ("      备份 SHA256 = {0}" -f (Get-IniSha -Path $script:backup)) 'Green'
    } | Out-Null

    # [2] 记录服务/守护原状态
    $svcOrig = Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'mysql' }
    $svcOrigRunning = @($svcOrig | Where-Object { $_.Status -eq 'Running' } | ForEach-Object { $_.Name })

    # [3] 停守护（关键前提，V-677）
    Step '2' "识别并停掉 mysqld 守护进程（否则停库无效）" {
        $g = Get-Guardian -WaitSec 8
        if ($g.detected) {
            $script:guardPid = $g.pid
            $script:guardName = $g.name
            Say ("      守护者 = {0} (PID {1})，它刚刚把 mysqld 拉起来了" -f $g.name, $g.pid) 'Yellow'
            $gp = Get-Process -Id $g.pid -ErrorAction SilentlyContinue
            if ($gp) {
                try { Stop-Process -Id $g.pid -Force -ErrorAction Stop; Say "      已停止守护进程 $($g.name)" 'Green' }
                catch { Say "      停守护失败：$($_.Exception.Message)" 'Red' }
                Start-Sleep -Seconds 2
            }
        } else {
            Say "      未发现守护者（停掉后没有被拉起来 -> 归服务或手工管理）" 'Green'
        }
    } | Out-Null

    # [4] 停库 + 等监听归零（判据 V-676）
    Step '3' "停止 mysqld 并等待 3306 监听数归零（判据：监听，不是进程数）" {
        foreach ($p in Get-MysqldProcs) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
        $n = Wait-Listen -Target 0 -TimeoutSec $StopTimeoutSec -AtLeast $false
        Say ("      3306 监听数 = {0}" -f $n)
        if ($n -ne 0) { throw "端口仍被占用（监听数=$n）-> 仍有实例受外部管理，中止以免改到不受控实例" }
        Say "      STAGE_PORT_ZERO_OK" 'Green'
    } | Out-Null

    # [5] 写免认证参数
    Step '4' "写入 skip-grant-tables（保留 my.ini 原编码）" {
        Set-SkipGrantParam -Path $ini | Out-Null
    } | Out-Null

    # [6] 起库
    Step '5' "以免认证参数启动 mysqld" {
        Start-MysqlInstance -Ini $ini
        $n = Wait-Listen -Target 1 -TimeoutSec $StopTimeoutSec -AtLeast $true
        Say ("      3306 监听数 = {0}" -f $n)
        if ($n -lt 1) { throw "起库超时，3306 未监听" }
    } | Out-Null

    # [7] 断言免认证确实生效（★ 不确认不许改口令）
    Step '6' "断言免认证生效（CURRENT_USER 必须是 skip-grants）" {
        $t = Test-SkipGrant
        Say ("      CURRENT_USER() = {0}" -f $t.who)
        if (-not ($t.ok -and $t.skip)) { throw "免认证未生效 -> 拒绝改口令（此时任何『改成功』都是假阳性，V-675）" }
        Say "      STAGE_SKIPGRANT_CONFIRMED" 'Green'
    } | Out-Null

    # [8] 改口令（5.7 唯一可行路径，V-674）
    if (-not $RestoreOnly) {
        Step '7' "UPDATE mysql.user 重置 root@localhost 口令 + FLUSH PRIVILEGES" {
            $esc = $NewPassword.Replace("'", "''")
            $sql = "UPDATE mysql.user SET authentication_string=PASSWORD('$esc') WHERE user='root' AND host='localhost'; FLUSH PRIVILEGES;"
            $r = Invoke-MySql -User 'root' -Pwd '' -Sql $sql -P $Port
            Say ("      SQL 退出码 = {0}" -f $r.code)
            if (-not $r.ok) { throw "改口令失败：$($r.out)" }
            $c = Invoke-MySql -User 'root' -Pwd '' -Sql "SELECT COUNT(*) FROM mysql.user WHERE user='root' AND host='localhost';" -P $Port
            Say ("      root@localhost 命中行数 = {0}（应为 1）" -f $c.out.Trim())
            if ($c.out.Trim() -ne '1') { throw "root@localhost 行数异常，停止" }
            Say "      STAGE_PWD_UPDATED" 'Green'
        } | Out-Null
    } else {
        Say "[7] 本次为 RestoreOnly，跳过改口令" 'Yellow'
    }

    # [9] 撤参数（覆盖备份）
    Step '8' "撤 skip-grant-tables（用备份字节级覆盖）" {
        Copy-Item -LiteralPath $script:backup -Destination $ini -Force
        $now = Get-IniSha -Path $ini
        Say ("      my.ini SHA256 = {0}" -f $now)
        if ($now -ne $iniShaBefore) { throw "my.ini 与操作前不一致，需人工核对" }
        Say "      INI_RESTORED_OK" 'Green'
    } | Out-Null

    # [10] 正常模式重启
    Step '9' "正常模式重启 mysqld" {
        foreach ($p in Get-MysqldProcs) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
        $n = Wait-Listen -Target 0 -TimeoutSec $StopTimeoutSec -AtLeast $false
        Say ("      停机后监听数 = {0}" -f $n)
        Start-MysqlInstance -Ini $ini
        $n = Wait-Listen -Target 1 -TimeoutSec $StopTimeoutSec -AtLeast $true
        Say ("      重启后监听数 = {0}" -f $n)
        if ($n -lt 1) { throw "正常模式起库失败，现场需人工介入" }
    } | Out-Null

    # [11] 复验（四向）
    Step '10' "复验：身份 / 新口令 / 旧口令 / 空口令" {
        $empty = Invoke-MySql -User 'root' -Pwd '' -Sql 'SELECT CURRENT_USER();' -P $Port
        Say ("      空口令      : {0}" -f $(if ($empty.ok) { '★★ 仍可登录 —— 免认证未撤除！' } else { "被拒(code=$($empty.code))" })) $(if ($empty.ok) { 'Red' } else { 'Green' })
        if ($empty.ok) { throw "空口令仍可登录，恢复失败" }

        if (-not $RestoreOnly) {
            $np = Invoke-MySql -User 'root' -Pwd $NewPassword -Sql 'SELECT CURRENT_USER();' -P $Port
            Say ("      新口令      : {0} → {1}" -f $(if ($np.ok) { '通过' } else { '失败' }), $np.out.Trim())
            if (-not $np.ok) { throw "新口令无法登录，改口令未生效" }

            if ($env:IR_MYSQL_OLD_PWD) {
                $op = Invoke-MySql -User 'root' -Pwd $env:IR_MYSQL_OLD_PWD -Sql 'SELECT CURRENT_USER();' -P $Port
                Say ("      旧口令      : {0}（应被拒）" -f $(if ($op.ok) { '★ 仍可登录 —— 未真正改掉' } else { "被拒(code=$($op.code))" })) $(if ($op.ok) { 'Red' } else { 'Green' })
            } else {
                Say "      旧口令      : 未提供比对口令（设 IR_MYSQL_OLD_PWD 可加验）" 'Yellow'
            }
        }

        $t = Test-SkipGrant
        Say ("      当前身份    : {0}" -f $t.who)
        if ($t.skip) { throw "实例仍处于 skip-grant 状态" }
        Say "      FINAL_PASS" 'Green'
    } | Out-Null

} catch {
    $failed = $true
    Say ""
    Say "★★ 流程中断：$($_.Exception.Message)" 'Red'
    Say "   正在执行善后（这正是 V-673 要求 try/finally 的原因）" 'Red'
} finally {
    # ---- 善后：无论成败，磁盘参数与端口状态都不许停在危险态
    Say ""
    Say "=========== 善后 ===========" 'White'

    if ($hadBackup -and $script:backup -and (Test-Path -LiteralPath $script:backup)) {
        $iniNow = $script:ResolvedIni
        $sha = Get-IniSha -Path $iniNow
        if ($sha -ne $iniShaBefore) {
            try {
                Copy-Item -LiteralPath $script:backup -Destination $iniNow -Force
                Say ("  my.ini 已用备份覆盖回滚，SHA256 = {0}" -f (Get-IniSha -Path $iniNow)) 'Green'
            } catch {
                Say ("  ★★ my.ini 回滚失败：$($_.Exception.Message)" ) 'Red'
                Say ("     请手工用 {0} 覆盖 {1}" -f $script:backup, $iniNow) 'Red'
            }
        } else {
            Say "  my.ini 与操作前一致，无需回滚" 'Green'
        }
    }

    # 守护 / 服务恢复
    if ($guardPid -or $svcOrigRunning.Count -gt 0) {
        try {
            foreach ($s in $svcOrigRunning) {
                $svc = Get-Service -Name $s -ErrorAction SilentlyContinue
                if ($svc -and $svc.Status -ne 'Running') { Start-Service -Name $s -ErrorAction Stop; Say "  已恢复服务 $s" 'Green' }
            }
        } catch { Say "  服务恢复失败：$($_.Exception.Message)" 'Yellow' }
    }

    if ((Get-ListenCount -P $Port) -eq 0) {
        try {
            Say "  3306 无人监听，尝试恢复实例（正常模式）" 'Yellow'
            Start-MysqlInstance -Ini $script:ResolvedIni
            $n = Wait-Listen -Target 1 -TimeoutSec $StopTimeoutSec -AtLeast $true
            Say ("  恢复后监听数 = {0}" -f $n) 'Green'
            if ($guardName -and $guardName -ne 'unknown') {
                Say "  ★ 守护进程 $guardName 需手工按原方式启动（面板服务 / 快捷方式）" 'Yellow'
            }
        } catch { Say "  实例恢复失败：$($_.Exception.Message) —— 需人工介入" 'Red' }
    }

    $t = Test-SkipGrant
    Say ("  终态 CURRENT_USER() = {0}" -f $t.who)
    if ($t.skip) { Say "  ★★ 仍处免认证状态，必须人工处理：撤 my.ini 中 skip-grant-tables 后重启" 'Red' }
    Say ("  日志与备份目录：{0}" -f $WorkDir) 'White'
    Say "============================" 'White'
}

if ($failed) {
    Say "结论：FAIL（现场已尽量回滚，见上方善后输出）" 'Red'
    exit 2
}
Say "结论：PASS" 'Green'
exit 0
