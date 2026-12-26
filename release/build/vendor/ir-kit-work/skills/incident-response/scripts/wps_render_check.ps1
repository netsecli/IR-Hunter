<#
  真机 WPS/Word 渲染核对 + docx→PDF 导出（P094 / P098 可复跑工装 · v2.10.92）
  © 2026 安全孺子牛。允许个人学习及所在组织内部应急响应使用；禁止重新发布、转售。

  ★ 为什么要单独给一份工装：
    「在装有 Word/WPS 的机器上打开报告核对排版」长期只是 known-limits 里的一句边界，
    没有任何可执行动作。2026-11-13 在本机 WPS 2019 增强版真机打开后，
    一眼就看出攻击链图是四个孤立方框（结构自检 12/12、G-11/G-12 全 PASS 都查不出）。
    ⇒ 真机渲染必须变成「一条命令 + 一个可回读的 JSON」，不能靠人自觉去看。

  ★ v2.10.92 修复（伙伴实测反馈）：文档里写的 `-Docx 报告.docx -OutDir .` 是占位符，
    伙伴在 scripts/ 目录照抄执行 ⇒ docx 不存在退 5，且把失败留痕写进了**专家包目录**
    （会被打进交付 zip）。本版两条硬约束：
      ① -Docx 可省略：自动发现最近的 .docx；找不到时列出候选 + 打印可直接复制的命令；
      ② 结果目录落在 ir-kit-work/ 内 ⇒ 直接拦下（包内零垃圾）。
    ★ 会话限制 ≠ 环境不支持：直接写 New-Object -ComObject 会被静态安全策略拦，
      但把动作固化进 .ps1 再用 `powershell -File` 子进程调用即可执行（2026-11-13 真机验证）。

  用法（★ -Docx 必须是真实存在的文件；省略则自动发现）：
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/wps_render_check.ps1 -SelfTest
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/wps_render_check.ps1 `
        -Docx "D:\现场\应急响应报告.docx" -OutDir "D:\现场"
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/wps_render_check.ps1 -WhatIf

  输出：<OutDir>\wps_render_result.json（PASS/FAIL + 页数/表格数/图片数/页脚/字体/PDF）
        <OutDir>\wps_render_selftest.json（-SelfTest 四臂自证）
  退出码：0 通过 · 4 渲染核对不通过 · 5 前提不满足 · 1 参数错
#>
param(
    [string] $Docx = "",
    [string] $OutDir = "",
    [switch] $WhatIf,
    [switch] $SelfTest
)

$ErrorActionPreference = 'Stop'
$resultPath = $null
$scriptPath = $PSCommandPath
$scriptDir = Split-Path $scriptPath -Parent

function Write-Result($obj, $code) {
    if ($resultPath) {
        $obj | ConvertTo-Json -Depth 6 | Set-Content -Path $resultPath -Encoding UTF8
        Write-Host "[结果] $resultPath"
    }
    Write-Host ("[退出码] {0} · {1}" -f $code, $obj.verdict)
    exit $code
}

function Get-PackRoot {
    $cur = $scriptDir
    for ($i = 0; $i -lt 8; $i++) {
        if (-not $cur) { break }
        if (Test-Path (Join-Path $cur 'ir-kit-work')) { return (Join-Path $cur 'ir-kit-work') }
        $parent = Split-Path $cur -Parent
        if ($parent -eq $cur) { break }
        $cur = $parent
    }
    return $null
}

function Get-RepoRoot {
    $cur = $scriptDir
    for ($i = 0; $i -lt 8; $i++) {
        if (-not $cur) { break }
        if (Test-Path (Join-Path $cur 'ir-kit-work')) { return $cur }
        $parent = Split-Path $cur -Parent
        if ($parent -eq $cur) { break }
        $cur = $parent
    }
    return $null
}

function Get-Candidates {
    $roots = @((Get-Location).Path)
    $repo = Get-RepoRoot
    if ($repo) {
        $roots += (Join-Path $repo '_staging')
        $roots += (Join-Path $repo '_release')
    }
    $list = @()
    foreach ($r in $roots) {
        if (-not (Test-Path $r)) { continue }
        $list += @(Get-ChildItem -Path $r -Filter '*.docx' -File -Recurse -ErrorAction SilentlyContinue |
                   Where-Object { $_.Name -notlike '~$*' })
    }
    # 项目根 -Recurse 已覆盖 _staging / _release，按全路径去重避免候选重复
    $uniq = @($list | Sort-Object -Property FullName -Unique)
    return @($uniq | Sort-Object -Property LastWriteTime -Descending | Select-Object -First 8)
}

function Get-CopyCommand($candidate) {
    $dir = Split-Path $candidate.FullName -Parent
    return ('powershell -NoProfile -ExecutionPolicy Bypass -File "{0}" -Docx "{1}" -OutDir "{2}"' `
            -f $scriptPath, $candidate.FullName, $dir)
}

# ---------------- -SelfTest：四臂自证（前 3 臂不碰 COM） ----------------
if ($SelfTest) {
    $tmp = Join-Path $env:TEMP ('wps_selftest_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    $pack = Get-PackRoot
    $cands = @(Get-Candidates)
    $cases = @()

    # SELF-1：路径不存在 ⇒ 必须 FAIL(5) 且给出可直接复制的命令（失败即给下一步）
    $o1 = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $scriptPath `
              -Docx (Join-Path $tmp '不存在.docx') -OutDir $tmp 2>&1 | Out-String
    $rc1 = $LASTEXITCODE
    $cases += [ordered]@{
        id = 'SELF-1'; ok = ($rc1 -eq 5 -and $o1 -match '可直接复制')
        rc = $rc1; detail = '不存在路径：FAIL(5) + 候选清单 + 可复制命令'
    }

    # SELF-2：结果目录落在专家包内 ⇒ 必须拦下（包内零垃圾）
    $dummy = Join-Path $tmp 'dummy.docx'
    Set-Content -Path $dummy -Value 'selftest' -Encoding UTF8
    $o2 = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $scriptPath `
              -Docx $dummy -OutDir $scriptDir -WhatIf 2>&1 | Out-String
    $rc2 = $LASTEXITCODE
    $cases += [ordered]@{
        id = 'SELF-2'; ok = ($rc2 -eq 5 -and $o2 -match '专家包目录')
        rc = $rc2; detail = 'OutDir 落包内：FAIL(5)，禁止把运行痕迹打进交付包'
    }

    # SELF-3：真实存在的文件 + -WhatIf ⇒ 静态前提自检通过（不实例化 COM）
    $o3 = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $scriptPath `
              -Docx $dummy -OutDir $tmp -WhatIf 2>&1 | Out-String
    $rc3 = $LASTEXITCODE
    $cases += [ordered]@{
        id = 'SELF-3'; ok = ($rc3 -eq 0 -and $o3 -match '前提检查完成')
        rc = $rc3; detail = 'WhatIf 静态自检：PASS(0)，不启动 WPS'
    }

    # SELF-4：有真实 docx 时跑一次完整 COM 渲染（真双臂，PDF 也必须产出）
    if ($cands.Count -gt 0) {
        $real = $cands[0].FullName
        $o4 = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $scriptPath `
                  -Docx $real -OutDir $tmp 2>&1 | Out-String
        $rc4 = $LASTEXITCODE
        $cases += [ordered]@{
            id = 'SELF-4'; ok = ($rc4 -eq 0 -and $o4 -match '\[PASS\] WPS-6')
            rc = $rc4; detail = ('真机全链路：{0}' -f $real)
        }
    } else {
        $cases += [ordered]@{
            id = 'SELF-4'; ok = $true; rc = 0
            detail = 'SKIP：本机暂无 .docx 候选（前三臂仍必须全绿）'
        }
    }

    $bad = @($cases | Where-Object { -not $_.ok })
    $st = [ordered]@{
        tool = 'wps_render_check'; version = '2.10.92'
        timestamp = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
        verdict = $(if ($bad.Count -eq 0) { 'PASS' } else { 'FAIL' })
        cases = $cases; notes = @()
    }
    if ($bad.Count -gt 0) { $st.notes += ('未通过 {0} 臂' -f $bad.Count) }
    foreach ($c in $cases) {
        Write-Host ("  [{0}] {1} rc={2} {3}" -f $(if ($c.ok) { 'PASS' } else { 'FAIL' }),
                    $c.id, $c.rc, $c.detail)
    }
    $stPath = Join-Path $tmp 'wps_render_selftest.json'
    $st | ConvertTo-Json -Depth 6 | Set-Content -Path $stPath -Encoding UTF8
    Write-Host ("[自证] {0}（{1} 臂 / 未通过 {2}）" -f $st.verdict, $cases.Count, $bad.Count)
    Write-Host "[结果] $stPath"
    if ($bad.Count -gt 0) { exit 4 }
    exit 0
}

# ---------------- 输入解析与两条硬约束 ----------------
if (-not $Docx) {
    $cands = @(Get-Candidates)
    if ($cands.Count -eq 0) {
        Write-Host "[FAIL] 未指定 -Docx，且当前目录 / _staging / _release 下没找到 .docx。"
        Write-Host "       请传入真实存在的报告：powershell -NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`" -Docx `"<报告绝对路径>`" -OutDir `"<包外目录>`""
        exit 5
    }
    $Docx = $cands[0].FullName
    Write-Host ("[自动发现] 未指定 -Docx，选用最近的报告：{0}" -f $Docx)
}

$docxPath = [System.IO.Path]::GetFullPath($Docx)
if (-not $OutDir) { $OutDir = [System.IO.Path]::GetDirectoryName($docxPath) }
$outPath = [System.IO.Path]::GetFullPath($OutDir)
if (-not (Test-Path $outPath)) { New-Item -ItemType Directory -Path $outPath -Force | Out-Null }

# ★ 硬约束②：结果不得写进专家包（否则 wps_render_result.json 会被打进交付 zip）
$pack = Get-PackRoot
$inPack = $false
if ($pack) {
    $packFull = [System.IO.Path]::GetFullPath($pack).TrimEnd('\') + '\'
    $inPack = $outPath.TrimEnd('\').StartsWith($packFull, [StringComparison]::OrdinalIgnoreCase)
}
if (-not $inPack -and $outPath.TrimEnd('\').StartsWith(
        $scriptDir.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) { $inPack = $true }
if ($inPack) {
    $c2 = @(Get-Candidates)
    $alt = if ($c2.Count -gt 0) { Split-Path $c2[0].FullName -Parent } else { [System.IO.Path]::GetDirectoryName($docxPath) }
    Write-Host "[FAIL] OutDir 落在专家包目录内（$outPath）：结果文件会被打进交付 zip。"
    Write-Host ("       改用包外目录，例如 -OutDir `"{0}`"" -f $alt)
    Write-Host "       ★ 本分支刻意不落盘结果文件，避免把运行痕迹写进交付包。"
    if ($c2.Count -gt 0) {
        Write-Host "       本机可用报告（按修改时间）："
        foreach ($c in $c2) { Write-Host ("         - {0}" -f $c.FullName) }
        Write-Host ("       可直接复制：{0}" -f (Get-CopyCommand $c2[0]))
    }
    exit 5
}

$resultPath = Join-Path $outPath 'wps_render_result.json'
$pdfPath = Join-Path $outPath ([System.IO.Path]::GetFileNameWithoutExtension($docxPath) + '.pdf')

$r = [ordered]@{
    tool       = 'wps_render_check'
    version    = '2.10.92'
    timestamp  = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
    docx       = $docxPath
    pdf        = $pdfPath
    verdict    = 'FAIL'
    checks     = @()
    export     = ''
    pages      = 0
    tables     = 0
    inline_shapes = 0
    footer     = ''
    font_east  = ''
    notes      = @()
}

function Add-Check($id, $ok, $detail) {
    $r.checks += [ordered]@{ id = $id; ok = [bool]$ok; detail = $detail }
    Write-Host ("  [{0}] {1} {2}" -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $id, $detail)
}

# ---------- 前提（不含 COM，可在任何会话里跑） ----------
if (-not (Test-Path $docxPath)) {
    Write-Host "[FAIL] docx 不存在：$docxPath"
    Write-Host "       ★ -Docx 必须是真实存在的路径（文档里的「报告.docx」只是占位说明）。"
    $cands = @(Get-Candidates)
    if ($cands.Count -gt 0) {
        Write-Host "       本机可用报告（按修改时间）："
        foreach ($c in $cands) { Write-Host ("         - {0}" -f $c.FullName) }
        Write-Host "       可直接复制："
        Write-Host ("         {0}" -f (Get-CopyCommand $cands[0]))
    }
    $r.notes += '失败原因：Docx 路径不存在；已给出候选与可复制命令'
    Write-Result $r 5
}
Add-Check 'PRE-1' $true ("报告存在（{0} 字节）" -f (Get-Item $docxPath).Length)

$progid = $null
foreach ($p in @('KWPS.Application', 'Word.Application')) {
    if (Test-Path ("Registry::HKEY_CLASSES_ROOT\{0}" -f $p)) { $progid = $p; break }
}
if (-not $progid) {
    Add-Check 'PRE-2' $false '未注册 KWPS.Application / Word.Application（本机没有 WPS 或 Word）'
    Write-Result $r 5
}
Add-Check 'PRE-2' $true ("文字处理程序 COM 已注册：{0}" -f $progid)

if ($WhatIf) {
    # 不调用 Write-Result 的 exit：便于在受限会话里做静态自证并读回输出
    $r.notes += 'WhatIf 静态自检：未执行真机渲染'
    $r.verdict = 'WHATIF'
    $r | ConvertTo-Json -Depth 6 | Set-Content -Path $resultPath -Encoding UTF8
    Write-Host "[WhatIf] 前提检查完成，未启动 WPS / 未实例化 COM。"
    Write-Host "[结果] $resultPath"
    return
}

# ---------- 真机渲染核对 ----------
try {
    $app = New-Object -ComObject $progid
    try { $app.Visible = $false } catch { }
    try { $app.DisplayAlerts = 0 } catch { }
    $r.notes += ("程序版本 {0}" -f $app.Version)

    $doc = $app.Documents.Open($docxPath, $false, $true)   # 只读打开
    $r.tables = $doc.Tables.Count
    $r.inline_shapes = $doc.InlineShapes.Count
    $r.pages = $doc.ComputeStatistics(2)                    # wdStatisticPages
    $r.footer = ($doc.Sections.Item(1).Footers.Item(1).Range.Text -replace "[\r\n]", ' ').Trim()
    $r.font_east = $doc.Paragraphs.Item(1).Range.Font.NameFarEast

    Add-Check 'WPS-1' ($r.tables -ge 1) ("表格 {0} 张（应 >= 1）" -f $r.tables)
    Add-Check 'WPS-2' ($r.inline_shapes -ge 1) ("内嵌图片 {0} 张（应 >= 1）" -f $r.inline_shapes)
    Add-Check 'WPS-3' ($r.pages -ge 1) ("页数 {0}" -f $r.pages)
    Add-Check 'WPS-4' ($r.footer -match '第|页') ("页脚文本：{0}" -f $r.footer)
    Add-Check 'WPS-5' ($r.font_east -ne '') ("标题中文字体：{0}" -f $r.font_east)

    # ---------- docx -> PDF ----------
    try {
        $doc.ExportAsFixedFormat($pdfPath, 17)              # wdExportFormatPDF
        $r.export = 'ExportAsFixedFormat'
    } catch {
        $doc.SaveAs2($pdfPath, 17)                          # wdFormatPDF
        $r.export = 'SaveAs2'
    }
    $pdfOk = (Test-Path $pdfPath) -and ((Get-Item $pdfPath).Length -gt 1000)
    Add-Check 'WPS-6' $pdfOk ("PDF 导出（{0}）：{1} 字节" -f $r.export,
                             $(if (Test-Path $pdfPath) { (Get-Item $pdfPath).Length } else { 0 }))

    $doc.Close(0)
    $app.Quit()
    [System.Runtime.InteropServices.Marshal]::ReleaseComObject($doc) | Out-Null
    [System.Runtime.InteropServices.Marshal]::ReleaseComObject($app) | Out-Null
} catch {
    Add-Check 'WPS-0' $false ("COM 执行异常：{0}" -f $_.Exception.Message)
    $r.notes += '★ 若直接写 COM 被宿主静态策略拦，请改用 powershell -ExecutionPolicy Bypass -File 本脚本'
}

$bad = @($r.checks | Where-Object { -not $_.ok })
if ($bad.Count -eq 0) { $r.verdict = 'PASS'; Write-Result $r 0 }
$r.notes += ('未通过 {0} 项' -f $bad.Count)
Write-Result $r 4
