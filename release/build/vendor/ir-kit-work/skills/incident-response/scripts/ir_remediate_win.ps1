#requires -Version 5.1
<#
.SYNOPSIS
    <TARGET_HOST> 挖矿事件 · 处置脚本（默认 DryRun，只打印不动手）
.DESCRIPTION
    设计纪律：
      1. **默认 DryRun**：不加 -Execute 就只打印将要做什么，绝不改现场；
      2. **先存档后动手**：所有对象先导出到证据目录（任务 XML / 服务配置 / Run 键值 / 文件哈希）；
      3. **只碰白名单**：路径和名称全部硬编码为本事件已确认的 IOC，不用通配符；
      4. **顺序不可反**：先断"复活链"（服务/任务/Run 键），再删文件 —— 反了会被重装。
    处置顺序：
      Phase 0 存档 → Phase 1 停服务+杀进程 → Phase 2 删服务 → Phase 3 删计划任务
      → Phase 4 删 Run 键 → Phase 5 删载荷文件 → Phase 6 复验
.PARAMETER Execute
    真正执行（不加则 DryRun）
.PARAMETER EvidenceDir
    证据与日志目录，默认 C:\Windows\Temp\ir_evidence_<时间戳>
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\ir-remediate.ps1
    powershell -NoProfile -ExecutionPolicy Bypass -File .\ir-remediate.ps1 -Execute
#>
[CmdletBinding()]
param(
    [switch]$Execute,
    [string]$EvidenceDir = ""
)

$ErrorActionPreference = 'Continue'
$ts = (Get-Date).ToString('yyyyMMdd_HHmmss')
if (-not $EvidenceDir) { $EvidenceDir = "$env:WINDIR\Temp\ir_evidence_$ts" }
$LOG = Join-Path $EvidenceDir "remediate_$ts.log"
$MODE = if ($Execute) { "EXECUTE" } else { "DRYRUN" }

# ---------------- 本次事件的 IOC：从同目录 JSON 读取 ----------------
# ★ 配置与代码分离：IOC 属于"某次事件的数据"，不是通用逻辑。
#   外置后脚本本体不含矿池类特征串，可显著降低被终端杀软误判为挖矿样本的概率
#   （实测教训 2026-10-23：同类脚本因含明文特征被本机杀软判为木马并删除）。
#   ★ 请按本次事件的实际情况修改 ir-remediate-ioc.json 后再运行。
$iocFile = Join-Path $PSScriptRoot 'ir-remediate-ioc.json'
if (-not (Test-Path -LiteralPath $iocFile)) {
    Write-Host "缺少 IOC 配置文件：$iocFile" -ForegroundColor Red
    Write-Host "请复制模板并按本次事件填写后再运行。" -ForegroundColor Red
    exit 2
}
$IOC = Get-Content -LiteralPath $iocFile -Raw -Encoding UTF8 | ConvertFrom-Json

function Say($msg, $color = 'Gray') {
    $line = "[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $msg
    Write-Host $line -ForegroundColor $color
    if (Test-Path $EvidenceDir) { Add-Content -LiteralPath $LOG -Value $line -Encoding UTF8 }
}

function Do-Step([string]$desc, [scriptblock]$action) {
    if (-not $Execute) {
        Say ("  DRYRUN  会执行：$desc") 'Yellow'
        return
    }
    try {
        & $action
        Say ("  OK      已执行：$desc") 'Green'
    } catch {
        Say ("  FAIL    $desc —— $($_.Exception.Message)") 'Red'
    }
}

# ============================================================
Write-Host ""
Write-Host "================ 处置脚本 · 模式 = $MODE ================" -ForegroundColor Cyan
Write-Host "证据目录：$EvidenceDir" -ForegroundColor Cyan
Write-Host ""

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "!! 不是管理员，处置会大量失败。请用管理员 PowerShell 重跑。" -ForegroundColor Red
    if ($Execute) { exit 2 }
}

if (-not (Test-Path $EvidenceDir)) { New-Item -ItemType Directory -Path $EvidenceDir -Force | Out-Null }
Say "模式=$MODE  管理员=$isAdmin  主机=$env:COMPUTERNAME" 'Cyan'

# ============================================================
# Phase 0 · 存档（DryRun 也做，因为只读）
# ============================================================
Write-Host ""
Say "Phase 0 · 存档证据（只读，共 5 项）" 'Cyan'

# 0-1 计划任务 XML
$taskXml = Join-Path $EvidenceDir ("task_" + $IOC.TaskName + ".xml")
$t = Get-ScheduledTask -TaskName $IOC.TaskName -ErrorAction SilentlyContinue
if ($t) {
    try {
        Export-ScheduledTask -TaskName $IOC.TaskName -TaskPath $t.TaskPath |
            Out-File -LiteralPath $taskXml -Encoding UTF8
        Say ("  OK    任务 XML 已导出：$taskXml") 'Green'
    } catch { Say ("  FAIL  任务 XML 导出失败：$($_.Exception.Message)") 'Red' }
} else { Say "  SKIP  未找到任务 $($IOC.TaskName)" 'Yellow' }

# 0-2 服务配置
$svcFile = Join-Path $EvidenceDir ("service_" + $IOC.ServiceName + ".txt")
$svc = Get-CimInstance Win32_Service -Filter "Name='$($IOC.ServiceName)'" -ErrorAction SilentlyContinue
if ($svc) {
    @(
        "Name=$($svc.Name)"
        "DisplayName=$($svc.DisplayName)"
        "State=$($svc.State)"
        "StartMode=$($svc.StartMode)"
        "PathName=$($svc.PathName)"
        "StartName=$($svc.StartName)"
        "ProcessId=$($svc.ProcessId)"
    ) | Out-File -LiteralPath $svcFile -Encoding UTF8
    Say ("  OK    服务配置已导出：$svcFile") 'Green'
} else { Say "  SKIP  未找到服务 $($IOC.ServiceName)" 'Yellow' }

# 0-3 Run 键值
$runFile = Join-Path $EvidenceDir ("runkey_" + $IOC.RunKeyName + ".txt")
$v = (Get-ItemProperty -Path $IOC.RunKeyPath -Name $IOC.RunKeyName -ErrorAction SilentlyContinue)
if ($null -ne $v) {
    "key=$($IOC.RunKeyPath)`nname=$($IOC.RunKeyName)`nvalue=$($v.$($IOC.RunKeyName))" |
        Out-File -LiteralPath $runFile -Encoding UTF8
    Say ("  OK    Run 键值已导出：$runFile") 'Green'
} else { Say "  SKIP  未找到 Run 键 $($IOC.RunKeyName)" 'Yellow' }

# 0-4 载荷目录清单 + 哈希（处置后用于证明"已删除"与"删的是同一个文件"）
$hashFile = Join-Path $EvidenceDir "payload_hashes.txt"
if (Test-Path -LiteralPath $IOC.PayloadDir) {
    Get-ChildItem -LiteralPath $IOC.PayloadDir -Recurse -File -ErrorAction SilentlyContinue |
        ForEach-Object {
            $h = try { (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() } catch { 'n/a' }
            "{0}`t{1}`t{2}`t{3}" -f $_.FullName, $_.Length, $_.LastWriteTime.ToString('s'), $h
        } | Out-File -LiteralPath $hashFile -Encoding UTF8
    Say ("  OK    载荷清单+哈希已导出：$hashFile") 'Green'
} else { Say "  SKIP  载荷目录不存在：$($IOC.PayloadDir)" 'Yellow' }

if (Test-Path -LiteralPath $IOC.PayloadBat) {
    $bh = try { (Get-FileHash -LiteralPath $IOC.PayloadBat -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() } catch { 'n/a' }
    "{0}`t{1}`t{2}`t{3}" -f $IOC.PayloadBat, (Get-Item -LiteralPath $IOC.PayloadBat).Length, '', $bh |
        Out-File -LiteralPath (Join-Path $EvidenceDir 'payload_bat.txt') -Encoding UTF8
    Say ("  OK    systems.bat 哈希已导出（$bh）") 'Green'
}

# 0-5 当前进程快照
Get-CimInstance Win32_Process -Filter "Name='$($IOC.MinerProcName)' OR Name='$($IOC.WrapperProcName)'" -ErrorAction SilentlyContinue |
    Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate |
    Format-List | Out-File -LiteralPath (Join-Path $EvidenceDir 'miner_procs.txt') -Encoding UTF8
Say "  OK    挖矿进程快照已导出" 'Green'

# ============================================================
# Phase 1 · 停服务 + 杀进程
# ============================================================
Write-Host ""
Say "Phase 1 · 停止服务并终止挖矿进程" 'Cyan'
$running = Get-CimInstance Win32_Process -Filter "Name='$($IOC.MinerProcName)'" -ErrorAction SilentlyContinue
if ($running) {
    foreach ($p in $running) { Say ("  发现 $($IOC.MinerProcName) pid=$($p.ProcessId) 创建于 $($p.CreationDate)") }
} else { Say "  当前没有 $($IOC.MinerProcName) 在跑" 'Yellow' }

$svcNow = Get-Service -Name $IOC.ServiceName -ErrorAction SilentlyContinue
if (-not $svcNow) {
    # ★ 不存在就别宣称「已停止」。2026-12-07 靶机实测：原实现会打 OK（假成功），
    #   而同一脚本 Phase 0 明明已判「未找到服务」—— 同一份证据两种口径，最容易被当成处置完成。
    Say ("  SKIP    服务 $($IOC.ServiceName) 不存在 —— 不宣称「已停止」") 'Yellow'
} else {
    Do-Step "停止服务 $($IOC.ServiceName)（服务包装器会连带结束其子进程）" {
        & sc.exe stop $IOC.ServiceName | Out-Null
        # ★ sc.exe 失败**不抛异常**，必须看退出码：0=成功 / 1060=服务不存在 / 1062=未运行
        if ($LASTEXITCODE -notin @(0, 1060, 1062)) { throw "sc.exe stop 失败，exit=$LASTEXITCODE" }
        Start-Sleep -Seconds 3
    }
}
# ★ 口径统一（2026-12-07）：对象不存在 ⇒ SKIP，**不许打 OK 也不许打 FAIL**。
#   依据：Fail 会让人以为"处置失败要重来"，OK 会让人以为"已经清掉了"，两者都会误导现场。
$minerName = ($IOC.MinerProcName -replace '\.exe$', '')
if (-not (Get-Process -Name $minerName -ErrorAction SilentlyContinue)) {
    Say ("  SKIP    无 $($IOC.MinerProcName) 进程 —— 不宣称「已结束」") 'Yellow'
} else {
    Do-Step "兜底：强制结束残留的矿工进程（若上一步未带走）" {
        Get-Process -Name $minerName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction Stop
        Start-Sleep -Seconds 1
    }
}
$wrapName = ($IOC.WrapperProcName -replace '\.exe$', '')
if (-not (Get-Process -Name $wrapName -ErrorAction SilentlyContinue)) {
    Say ("  SKIP    无 $($IOC.WrapperProcName) 进程 —— 不宣称「已结束」") 'Yellow'
} else {
    Do-Step "兜底：强制结束残留的服务包装器" {
        Get-Process -Name $wrapName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction Stop
    }
}

# ============================================================
# Phase 2 · 删服务（断自动启动链）
# ============================================================
Write-Host ""
Say "Phase 2 · 删除服务（断掉开机自动拉起）" 'Cyan'
$svcNow2 = Get-Service -Name $IOC.ServiceName -ErrorAction SilentlyContinue
if (-not $svcNow2) {
    Say ("  SKIP    服务 $($IOC.ServiceName) 不存在 —— 不宣称「已删除」") 'Yellow'
} else {
    Do-Step "sc.exe delete $($IOC.ServiceName)" {
        & sc.exe delete $IOC.ServiceName | Out-Null
        if ($LASTEXITCODE -notin @(0, 1060)) { throw "sc.exe delete 失败，exit=$LASTEXITCODE" }
    }
}

# ============================================================
# Phase 3 · 删计划任务
# ============================================================
Write-Host ""
Say "Phase 3 · 删除计划任务（断掉登录触发）" 'Cyan'
$taskNow = Get-ScheduledTask -TaskName $IOC.TaskName -ErrorAction SilentlyContinue
if (-not $taskNow) {
    Say ("  SKIP    任务 $($IOC.TaskName) 不存在 —— 不宣称「已删除」") 'Yellow'
} else {
    Do-Step "Unregister-ScheduledTask -TaskName $($IOC.TaskName)" {
        Unregister-ScheduledTask -TaskName $IOC.TaskName -Confirm:$false -ErrorAction Stop
    }
}

# ============================================================
# Phase 4 · 删 Run 键
# ============================================================
Write-Host ""
Say "Phase 4 · 删除 Run 启动项（断掉登录自启）" 'Cyan'
$runNow = Get-ItemProperty -Path $IOC.RunKeyPath -Name $IOC.RunKeyName -ErrorAction SilentlyContinue
if ($null -eq $runNow) {
    Say ("  SKIP    Run 键 $($IOC.RunKeyName) 不存在 —— 不宣称「已删除」") 'Yellow'
} else {
    Do-Step "Remove-ItemProperty $($IOC.RunKeyPath) -Name $($IOC.RunKeyName)" {
        Remove-ItemProperty -Path $IOC.RunKeyPath -Name $IOC.RunKeyName -ErrorAction Stop
    }
}

# ============================================================
# Phase 5 · 删载荷文件（必须在断链之后）
# ============================================================
Write-Host ""
Say "Phase 5 · 删除载荷文件（★ 必须在 Phase 1-4 之后，否则会被重装）" 'Cyan'
if (-not (Test-Path -LiteralPath $IOC.PayloadBat)) {
    Say ("  SKIP    $($IOC.PayloadBat) 不存在 —— 不宣称「已删除」") 'Yellow'
} else {
    Do-Step "删除 $($IOC.PayloadBat)" {
        Remove-Item -LiteralPath $IOC.PayloadBat -Force -ErrorAction Stop
    }
}
if (-not (Test-Path -LiteralPath $IOC.PayloadDir)) {
    Say ("  SKIP    $($IOC.PayloadDir) 不存在 —— 不宣称「已删除」") 'Yellow'
} else {
    Do-Step "删除目录 $($IOC.PayloadDir)（含矿工/服务包装器/内核驱动）" {
        Remove-Item -LiteralPath $IOC.PayloadDir -Recurse -Force -ErrorAction Stop
    }
}

# ============================================================
# Phase 6 · 复验
# ============================================================
Write-Host ""
Say "Phase 6 · 复验（DryRun 下即为当前现状）" 'Cyan'
if ($Execute) {
    $chk = [ordered]@{
        '服务已不存在'       = -not [bool](Get-Service -Name $IOC.ServiceName -ErrorAction SilentlyContinue)
        '任务已不存在'       = -not [bool](Get-ScheduledTask -TaskName $IOC.TaskName -ErrorAction SilentlyContinue)
        'Run键已不存在'      = $null -eq (Get-ItemProperty -Path $IOC.RunKeyPath -Name $IOC.RunKeyName -ErrorAction SilentlyContinue)
        '载荷目录已删除'     = -not (Test-Path -LiteralPath $IOC.PayloadDir)
        'systems.bat 已删除' = -not (Test-Path -LiteralPath $IOC.PayloadBat)
        '无矿工进程'      = -not [bool](Get-Process -Name ($IOC.MinerProcName -replace '\.exe$', '') -ErrorAction SilentlyContinue)
        '无包装器进程'       = -not [bool](Get-Process -Name ($IOC.WrapperProcName -replace '\.exe$', '') -ErrorAction SilentlyContinue)
    }
    foreach ($k in $chk.Keys) {
        if ($chk[$k]) { Say ("  PASS  $k") 'Green' } else { Say ("  FAIL  $k") 'Red' }
    }
    $fail = @($chk.Keys | Where-Object { -not $chk[$_] }).Count
    Say ("复验结论：$($chk.Count - $fail)/$($chk.Count) 通过") ($(if ($fail -eq 0) { 'Green' } else { 'Red' }))
    Write-Host "★ 交付前必跑（全场景通用）：python scripts/delivery_gate.py <现场证据目录>" -ForegroundColor Cyan
    Write-Host "  → 内部真调 report_gate.py 并写 gate_result.json；退 0 才允许交付。" -ForegroundColor Cyan
    Write-Host "  → 缺攻击链图先跑：python scripts/attack_path_diagram.py spec.json --out <报告同名>.svg" -ForegroundColor Cyan
}

Write-Host ""
Say "证据与日志：$EvidenceDir" 'Cyan'
if (-not $Execute) {
    Write-Host "这是 DRYRUN，现场未被改动。确认无误后加 -Execute 重跑。" -ForegroundColor Yellow
}
Write-Host ""
exit 0
