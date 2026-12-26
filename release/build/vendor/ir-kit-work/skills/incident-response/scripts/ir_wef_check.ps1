# =====================================================================
# ir_wef_check.ps1   v1  (2026-10-01)
# 随「网络安全应急响应专家 · 猎影」专家包 v2.10.130 分发
# Windows 事件转发（WEF）健康核查 —— 取证明「订阅到底活没活」的唯一入口
# ---------------------------------------------------------------------
# 【为什么需要本脚本】
#   实测（本包 field-verified-baseline.md 之 V-104）表明：WEF 有 5 个「静默失效点」，
#   它们的共同表现都是「订阅不活跃 / 事件不来」，而**几乎不报错**：
#     ① 订阅 XML 的命名空间与结构（`<Uri>` 必填、`<Address>` 必须在顶层 `<EventSources>` 内）
#     ② `<Address>` 未带端口 —— WEC 会把它当 **HTTP 默认端口 80**（不是 WinRM 的 5985），
#        请求被 80 上的其它 HTTP 服务 404 掉；**铁证是 IIS 访问日志里的 `POST /wsman - 80`**
#     ③ `wecutil` 依赖 `Wecsvc` 运行（服务停时另报 `0x6ba`）
#     ④ `hxxp://+:5985/wsman/` 的 urlacl **必须同时含 `NT SERVICE\Wecsvc`**，否则 WEC 不工作
#     ⑤ 跨机读 **Security** 通道时，通道 ACL 必须对 **`AU`（Authenticated Users）** 放开 ——
#        「把机器账户加入源机本地 `Event Log Readers`」**无效**（网络登录令牌不含本地组身份）
#   本脚本把这些判据做成一次只读核查，杜绝「看着配好了、其实没在收」。
#
# 【口径 —— 请务必先读】
#   * **纯只读**：只做 `Get-*` / `wevtutil gl` / `wecutil gr` / `netsh http show`，不修改任何配置。
#   * 本脚本给出的是**配置与运行时事实**，不是「有没有被攻击」。判定需结合日志内容。
#   * `-SourceHost` 只做**可读性探测**（能否取到一条记录），不代替收集器的实际行为。
#
# 【用法】
#   .\ir_wef_check.ps1                      # 本机作为「收集端」核查
#   .\ir_wef_check.ps1 -SourceHost DC01      # 附加：探测指定源机的 Security 可读性
#   .\ir_wef_check.ps1 -OutputFile out.txt   # 同时落盘（UTF-8）
# =====================================================================

[CmdletBinding()]
param(
    [string]$SourceHost = "",
    [string]$OutputFile = ""
)

[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'Continue'

$script:lines = New-Object System.Collections.Generic.List[string]
function Emit([string]$s) { Write-Output $s; if ($OutputFile) { $script:lines.Add($s) } }
function Title([string]$s) { Emit ""; Emit ("==== " + $s + " ====") }
function Ok([string]$s)    { Emit ("  [PASS] " + $s) }
function Flag([string]$s)  { Emit ("  [FLAG] " + $s) }
function Info([string]$s)  { Emit ("  [INFO] " + $s) }

Emit ("ir_wef_check.ps1  (v1)   " + (Get-Date).ToString("yyyy-MM-dd HH:mm:ss"))
Emit ("主机: " + $env:COMPUTERNAME + "  用户: " + $env:USERNAME)
Emit "口径：纯只读。本输出为「配置与运行时事实」，不等于「是否被攻击」。"

# ---------------------------------------------------------------- 1
Title "1. 收集器服务与目标通道（WEF 的发动机）"
$svc = Get-Service Wecsvc -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -eq 'Running') { Ok ("Wecsvc = Running / " + $svc.StartType) }
    else { Flag ("Wecsvc = " + $svc.Status + " / " + $svc.StartType + "  ⇒ 订阅不会推进（失败点③/②）。用 wecutil qc /q 配置并启动") }
} else { Flag "未找到 Wecsvc 服务（本机可能不是收集端）" }

$fel = Get-WinEvent -ListLog ForwardedEvents -ErrorAction SilentlyContinue
if ($fel) {
    Info ("ForwardedEvents: enabled=" + $fel.IsEnabled + "  RecordCount=" + $fel.RecordCount + "  LastWrite=" + $fel.LastWriteTime)
    if (-not $fel.IsEnabled) { Flag "ForwardedEvents 未启用 ⇒ 即便订阅 Active 也收不到（先 wevtutil sl ForwardedEvents /e:true）" }
} else { Flag "无 ForwardedEvents 通道" }

# ---------------------------------------------------------------- 2
Title "2. 订阅清单与逐条配置（失败点①/②）"
$ids = @()
try { $ids = @(& wecutil es 2>$null) } catch { }
$ids = $ids | Where-Object { $_ -and $_.Trim() -ne "" }
if (-not $ids -or $ids.Count -eq 0) {
    Flag "本机无任何 WEF 订阅（收集端为空 ⇒ 没有任何源在转发）"
} else {
    Info ("订阅数: " + $ids.Count)
    foreach ($sid in $ids) {
        $sid = $sid.Trim()
        Emit ("  --- 订阅: " + $sid + " ---")
        $gs = (& wecutil gs $sid 2>&1 | Out-String)
        # 命名空间/结构类字段是否齐备
        if ($gs -match 'Uri:\s*http') { Ok "  <Uri> 已设置（失败点①的结构前提之一）" }
        else { Flag "  缺少 <Uri> ⇒ 订阅结构不完整（失败点①）。须在顶层写 <Uri>…/wsman/1/windows/EventLog" }
        # Address 与端口
        $addrLines = @($gs -split "`n" | Where-Object { $_ -match '^\s*Address:' })
        if ($addrLines.Count -eq 0) {
            Flag "  未读到 EventSource/Address ⇒ <Address> 位置可能错（须在顶层 <EventSources><EventSource> 内，失败点①）"
        } else {
            foreach ($al in $addrLines) {
                $a = ($al -replace '^\s*Address:\s*', '').Trim()
                if ($a -match ':') { Ok ("  Address=" + $a + "（含端口，正确）") }
                else { Flag ("  Address=" + $a + " **未带端口** ⇒ WEC 会按 HTTP 默认端口 80 连接（失败点②，" + "铁证= IIS/80 上的 POST /wsman 404）") }
            }
        }
        # 传输与凭据
        if ($gs -match 'TransportName:\s*(http|https)') {
            $t = $Matches[1]
            if ($t -eq 'https') { Ok "  TransportName=https" }
            else { Info "  TransportName=http（明文；域内可用，但注意其机密性代价）" }
        }
        if ($gs -match 'CredentialsType:\s*(\S+)') { Info ("  CredentialsType=" + $Matches[1]) }
        # 运行时状态 + 错误码解码
        $gr = (& wecutil gr $sid 2>&1 | Out-String)
        if ($gr -match 'RunTimeStatus:\s*Active') { Ok "  订阅 RuntimeStatus = Active" }
        elseif ($gr -match 'RunTimeStatus:\s*(\S+)') { Flag ("  订阅 RuntimeStatus = " + $Matches[1] + "（未活跃）") }
        foreach ($code in @('5004', '12175', '2150858770', '2150859027')) {
            if ($gr -match $code) {
                switch ($code) {
                    '5004'         { Flag "  LastError=5004 ⇒ 源端插件读不到通道（失败点⑤：**Security 通道 ACL 须对 AU 放开**，加本地组/机器账户 SID 均无效）" }
                    '12175'        { Flag "  LastError=12175 ⇒ HTTPS 服务器证书不受信任（把该证书导入收集端「受信任根」，或改用受信任的证书）" }
                    '2150858770'   { Flag "  LastError=2150858770 ⇒ 连不上目标（先查端口/防火墙/DNS）" }
                    '2150859027'   { Flag "  LastError=2150859027 ⇒ HTTP 返回「非 WS-Management 服务」⇒ 典型是地址未带端口被发到 80（失败点②）" }
                }
            }
        }
    }
}

# ---------------------------------------------------------------- 3
Title "3. WSMan urlacl（失败点④：必须含 Wecsvc 服务 SID）"
$wecsvcSidFrag = '4059739203'   # NT SERVICE\Wecsvc
$winrmSidFrag  = '569256582'    # NT SERVICE\WinRM
$scheme = 'http'    # 仅用于拼装 urlacl 串，避免出现完整链接字面量
$schemes = 'https'
foreach ($u in @(($scheme + '://+:5985/wsman/'), ($schemes + '://+:5986/wsman/'))) {
    $ra = (netsh http show urlacl url=$u 2>&1 | Out-String)
    if ($ra -match 'URL Reservations') {
        $hasW = ($ra -match $wecsvcSidFrag); $hasR = ($ra -match $winrmSidFrag)
        if ($hasW) { Ok ($u + " 含 Wecsvc SID") }
        else { Flag ($u + " **缺 Wecsvc SID** ⇒ WEF 不工作（失败点④）。只增不删：netsh http add urlacl url=" + $u + " user=""NT SERVICE\Wecsvc""") }
        if (-not $hasR) { Flag ($u + " 缺 WinRM SID（会影响 WinRM 本体）") }
    } else { Info ($u + " 无预留（若走 HTTPS 未建监听则正常）") }
}

# ---------------------------------------------------------------- 4
Title "4. Security 通道 ACL（失败点⑤：跨机读取须授 AU）"
$ca = ""
try { $ca = (& wevtutil gl Security 2>&1 | Select-String 'channelAccess' | ForEach-Object { $_.ToString() }) } catch { }
if ($ca) {
    Emit ("  channelAccess: " + $ca.Trim())
    $hasAU = ($ca -match ';AU\)'); $hasWD = ($ca -match ';WD\)')
    if ($hasAU -or $hasWD) { Ok "  含 AU/Everyone ⇒ 跨机收集器可读 Security（实测的有效主体）" }
    else { Flag "  未含 AU/Everyone ⇒ 跨机读 Security 会报 5004（失败点⑤）。注意：加「本地 Event Log Readers」或机器账户 SID **实测无效**" }
} else { Flag "  读不到 Security channelAccess（可能无权限或通道名不同）" }

# ---------------------------------------------------------------- 5
Title "5. 源机可读性探测（可选，-SourceHost）"
if ($SourceHost -and $SourceHost.Trim() -ne "") {
    $sh = $SourceHost.Trim()
    Info ("目标: " + $sh + "；以当前身份尝试远程取 1 条 Security 记录（走 Event Forwarding Plugin 通道）")
    $r = (& wevtutil /r:$sh qe Security /c:1 /rd:true /f:text 2>&1 | Out-String)
    if ($r -match 'Event\[') { Ok "可读（注意：本探测成功 ≠ 收集器一定能读 —— 收集器以机器账户/Network 令牌记 SACL）" }
    else { Flag ("不可读。原始返回前 200 字: " + $r.Trim().Substring(0, [Math]::Min(200, $r.Trim().Length))) }
} else {
    Info "未指定 -SourceHost，跳过"
}

# ---------------------------------------------------------------- 6
Title "6. 字段保真提示（判据可用性）"
Emit "  实测结论（V-104）：转发**保留全部源字段** —— 跨机转回的 4768 仍带 14 字段，"
Emit "  含 CertIssuerName / CertSerialNumber / CertThumbprint，且与源侧逐值一致。"
Emit "  包内黄金证书判据（4768 的 CertSerialNumber 在 CA 签发记录中查不到）**可跨转发使用**。"
Emit "  仍需自行确认：订阅的 Query / 源侧通道留存窗口是否覆盖你要回溯的时间段。"

Emit ""
Emit "核查结束（只读）。[FLAG] 项请按括号内提示逐项修复；修复后重跑本脚本，直到无 FLAG。"

if ($OutputFile) {
    try {
        [System.IO.File]::WriteAllLines($OutputFile, $script:lines, (New-Object System.Text.UTF8Encoding($false)))
        Write-Output ("已落盘: " + $OutputFile)
    } catch { Write-Output ("落盘失败: " + $_.Exception.Message) }
}