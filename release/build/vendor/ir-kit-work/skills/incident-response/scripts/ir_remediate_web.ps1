#requires -Version 5.1
<#
.SYNOPSIS
    Web 后门事件处置脚本（默认 DryRun，只打印不动手）
.DESCRIPTION
    场景：Z-Blog 主题目录被写入一句话木马 + 攻击者建了管理员后门账户 + 双计划任务定时重投木马。
    本机实测（2026-10-23，<TARGET_HOST> / Server 2019）：
      两个几十字节的 php 文件 = 一句话木马（eval + POST 外部输入），连接密码固定；
      一个以 $ 结尾的账户在 Administrators 组（冒充计算机账户）；
      两个计划任务每次触发都重写其中一个木马文件。

    处置顺序**不可反**：
      Phase 0 存档 → Phase 1 删任务（断复活链）→ Phase 2 停用后门账户
      → Phase 3 移除 webshell → Phase 4 恢复防护 → Phase 5 复验
    ★ 必须先删任务：任务每次登录/空闲都会重写 404.php，先删文件等于白干。
.PARAMETER Execute
    真正执行（不加则 DryRun）
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\ir_remediate_web.ps1
    powershell -NoProfile -ExecutionPolicy Bypass -File .\ir_remediate_web.ps1 -Execute
#>
[CmdletBinding()]
param(
    [switch]$Execute,
    [string]$EvidenceDir = ""
)

$ErrorActionPreference = 'Continue'
$ts = (Get-Date).ToString('yyyyMMdd_HHmmss')
if (-not $EvidenceDir) { $EvidenceDir = "$env:WINDIR\Temp\ir_web_evidence_$ts" }
$LOG = Join-Path $EvidenceDir "remediate_web_$ts.log"
$MODE = if ($Execute) { "EXECUTE" } else { "DRYRUN" }

if (-not (Test-Path $EvidenceDir)) { New-Item -ItemType Directory -Path $EvidenceDir -Force | Out-Null }

function Say($msg, $color = 'Gray') {
    $line = "[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $msg
    Write-Host $line -ForegroundColor $color
    Add-Content -LiteralPath $LOG -Value $line -Encoding UTF8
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

# ---------------- 本事件 IOC（从同目录 JSON 读取，脚本本体不含明文） ----------------
$iocFile = Join-Path $PSScriptRoot 'ir-remediate-web-ioc.json'
if (-not (Test-Path -LiteralPath $iocFile)) {
    Write-Host "缺少 IOC 配置：$iocFile（请与脚本放同目录）" -ForegroundColor Red
    exit 2
}
$IOC = Get-Content -LiteralPath $iocFile -Raw -Encoding UTF8 | ConvertFrom-Json

Write-Host ""
Write-Host "=========== Web 后门处置 · 模式 = $MODE ===========" -ForegroundColor Cyan
Write-Host "证据目录：$EvidenceDir" -ForegroundColor Cyan
Write-Host ""

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Say "模式=$MODE  管理员=$isAdmin  主机=$env:COMPUTERNAME" 'Cyan'
if (-not $isAdmin -and $Execute) { Say "不是管理员，终止" 'Red'; exit 2 }

# ============================================================
# Phase 0 · 存档（只读）
# ============================================================
Write-Host ""
Say "Phase 0 · 存档证据" 'Cyan'

foreach ($t in $IOC.TaskNames) {
    $task = Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
    if ($task) {
        $out = Join-Path $EvidenceDir ("task_" + ($t -replace '[\\/:*?"<>|&]', '_') + ".xml")
        try {
            Export-ScheduledTask -TaskName $t -TaskPath $task.TaskPath | Out-File -LiteralPath $out -Encoding UTF8
            Say ("  OK    任务 XML：$t") 'Green'
        } catch { Say ("  FAIL  任务导出 $t：$($_.Exception.Message)") 'Red' }
    } else { Say ("  SKIP  任务不存在：$t") 'Yellow' }
}

$acc = Get-LocalUser -Name $IOC.BackdoorUser -ErrorAction SilentlyContinue
if ($acc) {
    @(
        "Name=$($acc.Name)"; "Enabled=$($acc.Enabled)"; "LastLogon=$($acc.LastLogon)"
        "PasswordLastSet=$($acc.PasswordLastSet)"; "Description=$($acc.Description)"
    ) | Out-File -LiteralPath (Join-Path $EvidenceDir "account.txt") -Encoding UTF8
    Say ("  OK    后门账户信息：$($IOC.BackdoorUser)（Enabled=$($acc.Enabled)）") 'Green'
} else { Say ("  SKIP  账户不存在：$($IOC.BackdoorUser)") 'Yellow' }

foreach ($f in $IOC.WebshellPaths) {
    if (Test-Path -LiteralPath $f) {
        $h = try { (Get-FileHash -LiteralPath $f -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() } catch { 'n/a' }
        $dst = Join-Path $EvidenceDir ("webshell_" + (Split-Path $f -Leaf))
        Copy-Item -LiteralPath $f -Destination $dst -Force -ErrorAction SilentlyContinue
        Say ("  OK    木马已存档：$f  ($((Get-Item -LiteralPath $f).Length) B, sha256=$($h.Substring(0,[Math]::Min(16,$h.Length)))）") 'Green'
    } else { Say ("  SKIP  文件不存在：$f") 'Yellow' }
}

if (Test-Path -LiteralPath $IOC.PayloadBat) {
    $hb = try { (Get-FileHash -LiteralPath $IOC.PayloadBat -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() } catch { 'n/a' }
    "{0}`tsha256={1}" -f $IOC.PayloadBat, $hb |
        Out-File -LiteralPath (Join-Path $EvidenceDir "payload_bat.txt") -Encoding UTF8
    Say ("  OK    投放脚本已存证：$($IOC.PayloadBat)") 'Green'
}

# ============================================================
# Phase 1 · 删计划任务（★ 必须最先，否则删完 webshell 会被重写）
# ============================================================
Write-Host ""
Say "Phase 1 · 删除计划任务（断掉复活链）" 'Cyan'
foreach ($t in $IOC.TaskNames) {
    if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) {
        Do-Step "Unregister-ScheduledTask -TaskName '$t'" {
            Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction Stop
        }
    } else { Say ("  SKIP  任务不存在：$t") 'Yellow' }
}

# ============================================================
# Phase 2 · 停用后门账户（先停用不删，保留可回溯）
# ============================================================
Write-Host ""
Say "Phase 2 · 停用后门账户（先 /active:no，不立即删除）" 'Cyan'
if (Get-LocalUser -Name $IOC.BackdoorUser -ErrorAction SilentlyContinue) {
    Do-Step "Disable-LocalUser -Name '$($IOC.BackdoorUser)'" {
        Disable-LocalUser -Name $IOC.BackdoorUser -ErrorAction Stop
    }
    Say "  提示：确认业务无影响后再手工删除：Remove-LocalUser -Name '$($IOC.BackdoorUser)'" 'DarkGray'
} else { Say ("  SKIP  账户不存在：$($IOC.BackdoorUser)") 'Yellow' }

# ============================================================
# Phase 3 · 移除 webshell + 投放脚本
# ============================================================
Write-Host ""
Say "Phase 3 · 移除 webshell 与投放脚本（★ 必须在 Phase 1 之后）" 'Cyan'
foreach ($f in $IOC.WebshellPaths) {
    if (Test-Path -LiteralPath $f) {
        Do-Step "删除 $f" { Remove-Item -LiteralPath $f -Force -ErrorAction Stop }
    } else { Say ("  SKIP  文件不存在：$f") 'Yellow' }
}
if (Test-Path -LiteralPath $IOC.PayloadBat) {
    Do-Step "删除投放脚本 $($IOC.PayloadBat)" { Remove-Item -LiteralPath $IOC.PayloadBat -Force -ErrorAction Stop }
}

# ============================================================
# Phase 4 · 恢复防护（该机实时保护自 2024-03-12 起就是关的）
# ============================================================
Write-Host ""
Say "Phase 4 · 恢复 Defender 实时保护" 'Cyan'
Do-Step "Set-MpPreference -DisableRealtimeMonitoring `$false" {
    Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
}
Do-Step "启动 WinDefend 服务（若被停用则为 Manual 并启动）" {
    $svc = Get-Service WinDefend -ErrorAction Stop
    if ($svc.StartType -eq 'Disabled') { & sc.exe config WinDefend start= manual | Out-Null }
    if ($svc.Status -ne 'Running') { Start-Service WinDefend -ErrorAction Stop }
}

# ============================================================
# Phase 5 · 复验
# ============================================================
Write-Host ""
Say "Phase 5 · 复验" 'Cyan'
if ($Execute) {
    $chk = [ordered]@{}
    foreach ($t in $IOC.TaskNames) {
        $chk["任务已删：$t"] = -not [bool](Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue)
    }
    $u = Get-LocalUser -Name $IOC.BackdoorUser -ErrorAction SilentlyContinue
    $chk["后门账户已停用"] = ($null -eq $u) -or (-not $u.Enabled)
    foreach ($f in $IOC.WebshellPaths) { $chk["已删除：$(Split-Path $f -Leaf)"] = -not (Test-Path -LiteralPath $f) }
    $chk["投放脚本已删"] = -not (Test-Path -LiteralPath $IOC.PayloadBat)
    try { $chk["实时保护已开"] = (Get-MpComputerStatus).RealTimeProtectionEnabled } catch { $chk["实时保护已开"] = $false }

    $fail = 0
    foreach ($k in $chk.Keys) {
        if ($chk[$k]) { Say ("  PASS  $k") 'Green' } else { Say ("  FAIL  $k") 'Red'; $fail++ }
    }
    # ★ 措辞纪律（2026-12-07）：这里是「目标状态是否达成」的复核，**不等于本次处置了几项**。
    #   现场本来就没有这些对象时，全 SKIP + 7/7 达成 很容易被读成「处置成功已确认」。
    Say ("目标状态复核：$($chk.Count - $fail)/$($chk.Count) 达成") ($(if ($fail -eq 0) { 'Green' } else { 'Red' }))
    Say "★ 说明：以上为「目标状态是否达成」，不代表本次实际删除了对应数量；" 'Yellow'
    Say "   若前序各 Phase 全为 SKIP，说明现场原本就不存在这些对象（不是处置过的结果）。" 'Yellow'
    Write-Host "★ 交付前必跑（全场景通用）：python scripts/delivery_gate.py <现场证据目录>" -ForegroundColor Cyan
    Write-Host "  → 内部真调 report_gate.py 并写 gate_result.json；退 0 才允许交付。" -ForegroundColor Cyan
    Write-Host "  → 缺攻击链图先跑：python scripts/attack_path_diagram.py spec.json --out <报告同名>.svg" -ForegroundColor Cyan
}

Write-Host ""
Say "证据与日志：$EvidenceDir" 'Cyan'
if (-not $Execute) { Write-Host "这是 DRYRUN，现场未改动。确认后加 -Execute。" -ForegroundColor Yellow }
Write-Host ""
exit 0
