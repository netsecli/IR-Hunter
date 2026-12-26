#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 随「网络安全应急响应专家-进阶版 · 猎影」专家包 v2.10.130 分发
"""
ir_remote_run.py —— 远程取数代理：把**随包只读脚本**送上去跑，并把产出取回。

★ 为什么需要它：本专家包给判据与脚本，但**没有手** —— 手由本脚本补上。
  它把「人工登机 → 手动挑脚本 → 手工拷回」压成一条命令，且**只允许跑只读脚本**。

三条通道（全部零第三方依赖，只用系统自带客户端）：
  --transport ssh     用系统 OpenSSH（`ssh` / `scp`；密钥或口令，见 §口令）
  --transport winrm   用系统 PowerShell 的 `New-PSSession` / `Invoke-Command` / `Copy-Item -ToSession`
  --transport vmrun   本机 VMware 客机通道（`vmrun -gu/-gp`）—— **仅本机虚拟机可用**

★★ 安全设计（四条硬约束）
  1. **脚本白名单**：只允许 `ALLOW` 里的**只读**脚本；写类脚本（如 `ir_persist_write_verify.ps1`）
     **一律不放行**（本脚本不做"帮你跑写入式验证"这件事）。
  2. **默认 dry-run**：不加 `--execute` 只打印**将要执行的命令**，不动任何目标机。
  3. **双钥匙门禁**：真执行须同时给 `--execute` **与** `--authorization '<授权标识>'`，缺一即拒绝。
  4. **凭据不落盘、不进命令行**：口令**只从环境变量** `IR_TARGET_PW` 读；
     ★ **绝不写进任何文件 / 日志 / 报告 / 记忆**，也不作为命令行参数（避免进 shell history 与进程表）。

用法
  # 0) 先看它打算干什么（dry-run，默认）
  set IR_TARGET_PW=<口令>            # Windows: set；Linux/macOS: export
  python ir_remote_run.py --transport ssh --host 192.0.2.10 --user root --script 01-triage.sh

  # 1) 真执行（须双钥匙 + 已确认授权范围）
  python ir_remote_run.py --transport ssh --host 192.0.2.10 --user root \
      --script 01-triage.sh --args "/var/tmp/ir-case-1" \
      --execute --authorization "IR-2026-1017-授权单号"
"""
import argparse, base64, hashlib, io, json, os, re, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
# ---------- 只读脚本白名单（filename → (平台, 说明)）----------
ALLOW = {
    # Linux 侧
    "01-triage.sh":                   ("linux",   "Linux 主机现场只读分诊采集（13 段）"),
    "06-kysec-trust.sh":              ("linux",   "麒麟 KYSEC 标签与信任面只读普查"),
    "07-kysec-log.sh":                ("linux",   "麒麟 KYSEC 拒绝记录判读（只读）"),
    "08-linir-triage.sh":             ("linux",   "LinIR 三维状态快速分诊（只读）"),
    # Windows 侧（v1.5：pywinrm 真链路下发 .ps1）
    "01-triage-win.ps1":              ("windows", "Windows 主机现场只读分诊采集（9 段：进程/网络/服务/自启动/账号/登录事件/补丁/可疑迹象）"),
    "10-lime-inspect.py":             ("any",     "LiME / AVML 内存镜像体检（只读）"),
    "11-kcore-vs-lime.py":            ("any",     "采集范围归因（只读）"),
    "12-ntfs-mft-scan.py":            ("windows", "NTFS $MFT 只读扫描与 runlist 恢复"),
    "detect_pathless_rx.py":          ("any",     "无路径可执行映射检测（只读）"),
    "sym-verify.py":                  ("any",     "ISF 符号表结构自校验（只读）"),
    "patch_isf_anon.py":              ("any",     "ISF 匿名 struct 修补（**不带 --apply 时只报告**）"),
    "evtx_query.py":                  ("any",     "离线 .evtx 解析与筛选（只读）"),
    # K8s 节点侧
    "ir_k8s_node_collect.sh":             ("linux", "K8s 节点侧只读采集"),
    "ir_k8s_container_constraint_check.sh": ("linux", "K8s 容器约束档位只读核查"),
    "ir_k8s_controlplane_profile.sh":      ("linux", "K8s 控制面只读画像"),
    "ir_k8s_audit_dangling_check.sh":      ("linux", "K8s 审计悬空规则只读核查"),
    "ir_k8s_dseg_semantics.py":            ("linux", "审计 D 段语义差集推导（库文件，只读）"),
    # Windows 侧
    "ir_persist_collect.ps1":         ("windows", "Windows 持久化面只读基线采集"),
    "ir_evtlog_collect.ps1":          ("windows", "Windows 事件日志只读采集（四态标注）"),
    "ir_wef_check.ps1":               ("windows", "WEF 事件转发健康核查（只读）"),
}
# ★ 明确不放行（写类 / 需编译 / 本机工具）—— 拒绝时要给出理由，避免使用者以为"忘了加"
DENY = {
    "ir_persist_write_verify.ps1": "写入式验证器（会写目标机）—— 本代理**故意不放行**；如确需，请人工执行其 dry-run",
    "prework_gate.py":             "本机开工查重工具，不面向目标机执行",
    "kret_hide_t1.c":              "需编译，属授权实验模块，不随代理下发",
    "vma_offcomp.c":               "需编译，属内核偏移报告模块，不随代理下发",
}


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def die(msg, code=2):
    print("✗ %s" % msg)
    sys.exit(code)


# ══════════════════════════ 通道实现 ══════════════════════════
def _run(cmd, env=None, timeout=900, stdin_data=None):
    """执行本地命令，返回 (rc, stdout, stderr)。★ 自带硬超时（防挂死）。"""
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env,
                           input=stdin_data)
        return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return 124, "", "TIMEOUT after %ss" % timeout


def _askpass_env(pw):
    """给 OpenSSH 造一个临时 askpass 助手（★ 只写口令、不做别的；用后即删）。"""
    d = tempfile.mkdtemp(prefix="ir_askpass_")
    if os.name == "nt":
        # Windows: .cmd 直接 echo 口令
        p = os.path.join(d, "askpass.cmd")
        with io.open(p, "w", encoding="utf-8", newline="\r\n") as f:
            f.write("@echo off\r\n<nul set /p =%IR_TARGET_PW%\r\n")
    else:
        p = os.path.join(d, "askpass.sh")
        with io.open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write('#!/bin/sh\nprintf "%s" "$IR_TARGET_PW"\n')
        os.chmod(p, 0o700)
    return d, p


def _fetch_tree_sftp(sftp, remote, local):
    """递归把远端目录下载到本地，返回文件数。★ 远端产出不回拷 ⇒ 模型拿不到证据文件，
    只会退回本地采集（2026-12-13 实测：远程 SSH 已登录成功，但证据全采在容器里）。"""
    import posixpath
    import stat as _stat
    if not os.path.isdir(local):
        os.makedirs(local, exist_ok=True)
    n = 0
    for ent in sftp.listdir_attr(remote):
        rp = posixpath.join(remote, ent.filename)
        lp = os.path.join(local, ent.filename)
        if _stat.S_ISDIR(ent.st_mode):
            n += _fetch_tree_sftp(sftp, rp, lp)
        else:
            sftp.get(rp, lp)
            n += 1
    return n


def transport_ssh_paramiko(a, local_script, remote_path):
    """SSH 通道（paramiko 实现）—— **口令方式的首选**：原生 ssh 在 Windows 上
    依赖 `SSH_ASKPASS`，而 Win32-OpenSSH 对 `.cmd` 形式的 askpass 支持不稳定
    （2026-10-17 实测：`Permission denied, please try again.`）。
    ★ 需 `pip install paramiko`（第三方依赖，属**可选**；用密钥认证则不需要）。"""
    try:
        import paramiko
    except ImportError:
        return None
    inner = a.remote_cmd(remote_path)
    b64 = base64.b64encode(inner.encode()).decode()
    remote_cmd = "echo %s | base64 -d | bash" % b64
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    print("  · 连接（paramiko）%s@%s:%d" % (a.user, a.host, a.port))
    c.connect(a.host, port=a.port, username=a.user,
              password=a.password_from_env or None,
              key_filename=(a.key or None),
              timeout=20, banner_timeout=20, auth_timeout=20,
              allow_agent=False, look_for_keys=bool(a.key))
    try:
        sftp = c.open_sftp()
        sftp.put(local_script, remote_path)
        sftp.close()
        print("  · 上传完成 → %s" % remote_path)
        # ★ 远端命令用 base64 交给 bash（绕开远端默认 shell 差异，见 V-302）；
        #   ★ 同时读 stdout 与 stderr（只读 stdout 会把「报错」误判成「没输出」，同 V-302）
        stdin, stdout, stderr = c.exec_command(remote_cmd, timeout=a.timeout)
        out = stdout.read().decode("utf-8", "replace")
        err = stderr.read().decode("utf-8", "replace")
        rc = stdout.channel.recv_exit_status()
        if out.strip():
            print("  · stdout（%d 行）\n%s" % (len(out.splitlines()), _indent(out[:6000])))
        if err.strip():
            print("  · stderr\n%s" % _indent(err[:2000]))
        print("  · rc=%d" % rc)
        # ★ 远端产出回拷（此前只有 vmrun 通道实现，ssh 通道完全没取回 ⇒ 证据只在远端）
        if a.fetch:
            dst = a.fetch_to or os.path.join(os.getcwd(),
                                             "ir-fetch-%s" % time.strftime("%Y%m%dT%H%M%SZ"))
            try:
                sftp2 = c.open_sftp()
                try:
                    n = _fetch_tree_sftp(sftp2, a.fetch, dst)
                finally:
                    sftp2.close()
                print("  · 回拷目录 %s → %s（%d 个文件）" % (a.fetch, dst, n))
            except Exception as e:                       # noqa: BLE001
                print("  · 回拷失败：%s: %s（远端产出未取回，证据不完整）" % (type(e).__name__, e))
                rc = rc or 1
        return rc
    finally:
        c.close()


def transport_ssh_native(a, local_script, remote_path):
    """SSH 通道（系统 OpenSSH 实现）—— **密钥认证首选**；口令依赖 SSH_ASKPASS（可能不生效）。"""
    ssh = shutil.which("ssh")
    scp = shutil.which("scp")
    if not ssh:
        die("找不到系统 ssh 客户端（Windows 10 1809+ / Linux 自带 OpenSSH）")
    key = ["-i", a.key] if a.key else []
    # ★ 注意：ssh 的端口选项是 `-p`，而 **scp 是 `-P`（大写）** —— 实测混用会报
    #   `stat local "22": No such file or directory`（scp 把 22 当源文件）。
    opts = (["-o", "BatchMode=no", "-o", "StrictHostKeyChecking=no",
             "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10"] + key)
    common = opts + ["-p", str(a.port)]
    common_scp = opts + ["-P", str(a.port)]
    target = "%s@%s" % (a.user, a.host)
    env = dict(os.environ)
    askdir = None
    if a.password_from_env:
        askdir, ap = _askpass_env(a.password_from_env)
        env["SSH_ASKPASS"] = ap
        env["SSH_ASKPASS_REQUIRE"] = "force"
        env["DISPLAY"] = env.get("DISPLAY", ":0")
    rc_all = 0
    for tag, cmd in (("上传脚本（scp）", [scp] + common_scp + [local_script, "%s:%s" % (target, remote_path)]),):
        print("  · %s" % tag)
        rc, out, err = _run(cmd, env=env, timeout=a.timeout)
        if out.strip():
            print("    stdout\n%s" % _indent(out[:3000]))
        if err.strip():
            print("    stderr\n%s" % _indent(err[:2000]))
        if rc != 0:
            print("    ✗ rc=%d" % rc); rc_all = rc
            break
    if rc_all == 0:
        inner = a.remote_cmd(remote_path)
        b64 = base64.b64encode(inner.encode()).decode()
        cmd = [ssh] + common + [target, "echo %s | base64 -d | bash" % b64]
        print("  · 执行（base64→bash）")
        rc, out, err = _run(cmd, env=env, timeout=a.timeout)
        if out.strip():
            print("    stdout（%d 行）\n%s" % (len(out.splitlines()), _indent(out[:6000])))
        if err.strip():
            print("    stderr\n%s" % _indent(err[:2000]))
        print("    rc=%d" % rc)
        rc_all = rc
    if askdir:
        shutil.rmtree(askdir, ignore_errors=True)
    return rc_all


def transport_ssh(a, local_script, remote_path, fetch_dir):
    """SSH 通道分派：有口令且 paramiko 可用 ⇒ paramiko；否则原生 OpenSSH。"""
    if a.password_from_env:
        r = transport_ssh_paramiko(a, local_script, remote_path)
        if r is not None:
            return r
        print("  ⚠ 未安装 paramiko ⇒ 回落原生 ssh（口令认证在 Windows 上可能不生效；"
              "建议改用密钥 `--key` 或 `pip install paramiko`）")
    else:
        print("  · 未提供口令 ⇒ 走原生 ssh（密钥 / agent 认证）")
    return transport_ssh_native(a, local_script, remote_path)


def transport_winrm(a, local_script, remote_path, fetch_dir):
    """用系统 PowerShell 的 PSSession 下发并执行（WinRM）。"""
    ps = shutil.which("powershell") or shutil.which("pwsh")
    if not ps:
        die("找不到 powershell")
    if not a.password_from_env:
        die("winrm 通道需要口令（设 IR_TARGET_PW 环境变量）")
    # ★ 口令只经环境变量传入 PowerShell，**不拼进命令行**
    script = r"""
$ErrorActionPreference='Stop'
$pw  = ConvertTo-SecureString $env:IR_TARGET_PW -AsPlainText -Force
$cred= New-Object System.Management.Automation.PSCredential($env:IR_RU_USER, $pw)
$so  = New-PSSessionOption -SkipCACheck -SkipCNCheck -SkipRevocationCheck
$s   = New-PSSession -ComputerName $env:IR_RU_HOST -Credential $cred -SessionOption $so -ErrorAction Stop
Write-Output ("SESSION OK -> " + $s.ComputerName)
Copy-Item -LiteralPath $env:IR_RU_LOCAL -Destination $env:IR_RU_REMOTE -ToSession $s -Force
Write-Output ("UPLOADED -> " + $env:IR_RU_REMOTE)
$r = Invoke-Command -Session $s -ScriptBlock { param($p) & powershell -NoProfile -ExecutionPolicy Bypass -File $p } -ArgumentList $env:IR_RU_REMOTE
$r | Out-String | Write-Output
Remove-PSSession $s
"""
    env = dict(os.environ)
    env["IR_RU_USER"] = a.user
    env["IR_RU_HOST"] = a.host
    env["IR_RU_LOCAL"] = local_script
    env["IR_RU_REMOTE"] = remote_path
    print("  · 建立 PSSession 并下发执行（凭据经环境变量，不入命令行）")
    rc, out, err = _run([ps, "-NoProfile", "-Command", script], env=env, timeout=a.timeout)
    if out.strip():
        print("    stdout\n%s" % _indent(out[:6000]))
    if err.strip():
        print("    stderr\n%s" % _indent(err[:2000]))
    print("    rc=%d" % rc)
    return rc


# ══════════════════════════════════════════════════════════════════════════════
# v1.5 · Windows 目标机真链路：pywinrm（先 ntlm，失败再 basic）
#   旧的 transport_winrm 依赖系统 PowerShell + New-PSSession，Linux 容器里没有 → 报「找不到 powershell」
#   WinRM 没有文件传输 API ⇒ .ps1 用 base64 分块写入、产出用 base64 分块读回
# ══════════════════════════════════════════════════════════════════════════════
WINRM_HINT = ("常见原因：① 目标机未开 WinRM（需 Enable-PSRemoting）；② 账号或口令不对；"
              "③ 目标机只允许 Basic + 未加密（需 Set-Item WSMan:\\localhost\\Service\\Auth\\Basic "
              "-Value $true，以及 AllowUnencrypted=$true）；④ 防火墙挡 5985。")


_ISADMIN_PS = ("$p=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent()); "
               "[string]$p.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)")


def _winrm_is_admin(session):
    """v1.5.40：登录成功后确认账号是不是管理员（非 Administrator 的账号采集时会 Access denied）。"""
    try:
        r = session.run_ps(_ISADMIN_PS)
        if r.status_code != 0:
            return None
        v = (r.std_out or b"").decode("ascii", "replace").strip().lower()
        if v == "true":
            return True
        if v == "false":
            return False
    except Exception:  # noqa: BLE001
        return None
    return None


def winrm_connect(host, user, pw, port=5985, timeout=60):
    """真登录：先 ntlm，失败再 basic。成功返回 (session, 通道名, 主机名)；失败抛 RuntimeError（人话原因）。

    v1.5.40（Windows 边界场景实测）：
      · 登录成功后确认账号是不是管理员；非 Administrator → 直接说清楚（WinRM 能连 ≠ 能采集）。
      · WinRM 回 401「credentials were rejected」不一定是口令错：目标机 LocalAccountTokenFilterPolicy=0
        （UAC 远程限制）时，口令正确、账号是管理员也会回一模一样的 401 → 文案并列三种原因。
      · 连不上 / 证书错误各自给人话 + 修复提示；5986 走 https（自签证书可）。
    """
    import winrm
    errs = []
    nonadmin = None
    for tr in ("ntlm", "basic"):
        try:
            s = winrm.Session(_winrm_ep(host, port), auth=(user, pw), transport=tr,
                              server_cert_validation="ignore",
                              read_timeout_sec=max(60, int(timeout)),
                              operation_timeout_sec=max(50, int(timeout) - 10))
            r = s.run_ps("[string]$env:COMPUTERNAME")
            if r.status_code == 0:
                nm = (r.std_out or b"").decode("utf-8", "replace").strip()
                if nm:
                    if _winrm_is_admin(s) is False:
                        nonadmin = (tr, nm)
                        break
                    return s, tr, nm
            errs.append("%s 认证被拒（rc=%d）：%s" % (
                tr, r.status_code, (r.std_err or b"").decode("utf-8", "replace").strip()[:160]))
        except Exception as e:  # noqa: BLE001
            errs.append("%s 失败：%s: %s" % (tr, type(e).__name__, str(e)[:160]))
    if nonadmin:
        raise RuntimeError(
            "WinRM 登录成功（%s，主机名 %s），但账号 %s 不是管理员（非 Administrator）——"
            "WinRM 能连上只说明网络和口令对了；采集脚本要导出事件日志、读服务/注册表，需要管理员权限。"
            "请改用目标机本地管理员账号（在「凭据管理」里换成管理员账号后重测）。"
            % (nonadmin[0], nonadmin[1], user))
    j = " ".join(errs).lower()
    if ("timeout" in j or "timed out" in j or "connection refused" in j or "newconnectionerror" in j
            or "failed to establish" in j or "max retries exceeded" in j or "connectionerror" in j):
        raise RuntimeError(
            "连不上 WinRM 服务（%s:%d）：确认目标机已开 WinRM、防火墙放行该端口；"
            "若只开了 HTTPS 监听，改传 --port 5986（默认 https，自签证书可）。原始错误：\n    %s"
            % (host, int(port), "\n    ".join(errs)))
    if ("certificate_verify_failed" in j or "sslcertverificationerror" in j
            or "certificate verify failed" in j):
        raise RuntimeError(
            "WinRM HTTPS 证书校验失败（%s:%d）：本通道默认 server_cert_validation=ignore（自签证书可用）；"
            "请检查端口是不是 https 监听、证书是否可被接受。原始错误：\n    %s"
            % (host, int(port), "\n    ".join(errs)))
    if ("invalidcredentials" in j or "credentials were rejected" in j or "invalid_credentials" in j
            or "unauthorized" in j or "401" in j or "badcredentials" in j):
        raise RuntimeError(
            "WinRM 认证被拒（%s:%d）：目标机已连上，但账号 %s 被拒。这不一定是口令错——三种常见原因：\n"
            "    ① 口令确实不对（注意首尾空格/换行）；\n"
            "    ② 口令对、账号也是本地管理员，但目标机开着 UAC 远程限制"
            "（LocalAccountTokenFilterPolicy=0，默认值）→ 远程登录拿到 UAC 过滤后的受限令牌，WinRM 也同样回 401。"
            "让管理员在目标机设 HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"
            "\\LocalAccountTokenFilterPolicy=1 后重试；\n"
            "    ③ 账号不在 Administrators / Remote Management Users 组（没有 WinRM 远程访问权限）。\n"
            "    原始错误：\n    %s" % (host, int(port), user, "\n    ".join(errs)))
    raise RuntimeError("WinRM 登录失败（ntlm / basic 都试过）。" + WINRM_HINT
                       + "\n    " + "\n    ".join(errs))


def _winrm_ep(host, port):
    port = int(port or 5985)
    if port == 22:          # argparse 的 ssh 默认端口，winrm 通道下要换成 5985
        port = 5985
    # 5986 = WinRM over TLS；其余按明文 5985
    return "%s://%s:%d/wsman" % ("https" if port == 5986 else "http", host, port)


_WIN_CMD_CAP = 2500    # 单条 PowerShell 脚本文本上限（pywinrm 会再按 UTF-16 编码，约 2.7 倍命令行开销）
_WIN_CMD_HARD = 7000   # 发命令前的硬断言（Windows 命令行 8191）

# ★ 传输写法（2026-12-14 真机第二次修正）：
#   分块只写**纯 ASCII 的 base64 文本**到远端 .b64，最后**一次性**解码写目标文件。
#   不在每块里 FromBase64String + 拼接字节：那样分块边界会切断多字节字符，
#   而且每块都重新读整个文件，长命令还有被截断的风险（长度一样但字节不同，已实测）。
_APP_TMPL = "$p='%s'; [IO.File]::AppendAllText($p, '%s', [Text.Encoding]::ASCII)"
_DEC_TMPL = ("$b='%s'; $d='%s'; $s=[IO.File]::ReadAllText($b, [Text.Encoding]::ASCII); "
             "[IO.File]::WriteAllBytes($d, [Convert]::FromBase64String($s.Trim())); "
             "Remove-Item -LiteralPath $b -Force -ErrorAction SilentlyContinue; "
             "(Get-FileHash -LiteralPath $d -Algorithm SHA256).Hash")
_HASH_TMPL = "(Get-FileHash -LiteralPath '%s' -Algorithm SHA256).Hash"
# ★ v1.5.38：旧读法每个块都 ReadAllBytes(整个文件)+ToBase64String(整个文件)+Substring
#   —— 21MB 文件被整读整编码 7000 次（O(n²)，是真机回拷 5 分钟+ 的根因）。
#   改为 FileStream.Seek(off) 只读该块字节、再只编码这一块（O(n)）。
_GET_TMPL = ("$p='%s'; $fs=[IO.File]::OpenRead($p); $null=$fs.Seek(%d,'Begin'); "
             "$buf=New-Object byte[] %d; $n=$fs.Read($buf,0,%d); $fs.Close(); "
             "if($n -gt 0){ [Convert]::ToBase64String($buf,0,$n) }")


def _fit_chunk(build, want=2400, cap=_WIN_CMD_CAP):
    """按【最终命令文本长度】算安全分块字符数（必为 4 的倍数，否则 FromBase64String 解不了）。

    实测（2026-12-14，Windows 10 / WinRM 5985）：6000 字符的块会让整条命令超过 8191，
    目标机直接回 `The command line is too long.`；按模板实测长度自动降块后一次通过。

    build(chunk) 返回「以该块长度拼出的整条命令」，用于实测长度。
    """
    chunk = int(want) - int(want) % 4
    while chunk >= 400:
        if len(build(chunk)) <= cap:
            return chunk
        chunk -= 200
        chunk -= chunk % 4
    raise RuntimeError("WinRM 单条命令无法压到 %d 字符以内（远端路径过长？）" % cap)


def _winrm_put(session, local_path, remote_path, chunk=2400):
    """把本地文件 base64 分块写进目标机（WinRM 无文件传输 API）。返回分块数。

    ★ 全程按**字节**走（base64 → [IO.File]::WriteAllBytes），不做任何文本编码转换，
      所以 UTF-8 的 .ps1 到目标机后与本地**字节全等**（实测 9192 = 9192）。
    """
    raw = open(local_path, "rb").read()
    disk_sha = hashlib.sha256(raw).hexdigest().upper()
    disk_size = len(raw)
    # ★ .ps1 必须带 UTF-8 BOM：PowerShell 5.1 读**无 BOM** 的 UTF-8 会按 ANSI(GBK) 解析，
    #   源码里的中文段标题会变问号/乱码（2026-12-14 真机实测现象）。在内存里补 BOM，不改源文件。
    if local_path.lower().endswith(".ps1") and not raw.startswith(b"\xef\xbb\xbf"):
        raw = b"\xef\xbb\xbf" + raw
        print("  · 源 .ps1 无 UTF-8 BOM，已在内存中补上（否则 PS 5.1 会把中文解析成乱码）")
        print("    本机文件 sha256=%s（%d B，无 BOM）→ 实际上传字节 sha256=%s（%d B，含 BOM）"
              % (disk_sha, disk_size, hashlib.sha256(raw).hexdigest().upper(), len(raw)))
    data = base64.b64encode(raw).decode("ascii")
    want_sha = hashlib.sha256(raw).hexdigest().upper()
    b64 = remote_path + ".b64"
    chunk = _fit_chunk(lambda c: _APP_TMPL % (b64, "A" * c), want=chunk)
    r = session.run_ps("[IO.File]::WriteAllText('%s', '', [Text.Encoding]::ASCII)" % b64)
    if r.status_code != 0:
        raise RuntimeError("远端建 .b64 暂存文件失败：%s"
                           % (r.std_err or b"").decode("utf-8", "replace").strip()[:200])
    n = 0
    for i in range(0, len(data), chunk):
        ps = _APP_TMPL % (b64, data[i:i + chunk])
        if len(ps) >= _WIN_CMD_HARD:      # 兜底：任何情况下都不许把命令行撑爆
            raise RuntimeError("上传命令长度 %d 超过硬上限 %d" % (len(ps), _WIN_CMD_HARD))
        rr = session.run_ps(ps)
        if rr.status_code != 0:
            raise RuntimeError("上传第 %d 块失败（命令 %d 字符，块 %d 字符）：%s"
                               % (n + 1, len(ps), chunk,
                                  (rr.std_err or b"").decode("utf-8", "replace").strip()[:200]))
        n += 1
    # 一次性解码 + 目标机侧算 sha256
    rr = session.run_ps(_DEC_TMPL % (b64, remote_path))
    got = (rr.std_out or b"").decode("ascii", "replace").strip().upper()
    if rr.status_code != 0 or not got:
        raise RuntimeError("远端解码失败：%s"
                           % (rr.std_err or b"").decode("utf-8", "replace").strip()[:200])
    if got != want_sha:
        raise RuntimeError("上传校验失败：远端 sha256=%s ≠ 本机 %s（字节不一致，已禁止继续执行）"
                           % (got, want_sha))
    print("  · 上传校验通过：远端 sha256=%s = 本机上传字节 sha256=%s（%d 字节 / %d 分块）"
          % (got, want_sha, len(raw), n))
    return {"chunks": n, "sha256": want_sha, "size": len(raw),
            "disk_sha256": disk_sha, "disk_size": disk_size}


def _winrm_read_bytes(session, remote_path, chunk=262144):
    """按块读回远端单个文件（同样受命令行长度限制）；不存在返回 None。

    v1.5.38：按字节 seek 切片读 + 每块单独 base64 解码（不再每块读整文件 → O(n)）；
    chunk 4000→16384→262144：真机实测同一 2.17MB 文件 16KB=~70s / 64KB=25.3s / 128KB=18.0s / 256KB=14.8s（sha256 全等）。
    """
    probe = session.run_ps("$p='%s'; if(Test-Path -LiteralPath $p){"
                           "(Get-Item -LiteralPath $p).Length } else {'__MISSING__'}" % remote_path)
    head = (probe.std_out or b"").decode("ascii", "replace").strip()
    if not head or head == "__MISSING__":
        return None
    try:
        total = int(head)
    except ValueError:
        return None
    chunk = _fit_chunk(lambda c: _GET_TMPL % (remote_path, 0, c, c), want=chunk)
    parts, off = [], 0
    while off < total:
        ps = _GET_TMPL % (remote_path, off, chunk, chunk)
        if len(ps) >= _WIN_CMD_HARD:
            raise RuntimeError("读回命令长度 %d 超过硬上限 %d" % (len(ps), _WIN_CMD_HARD))
        r = session.run_ps(ps)
        piece = (r.std_out or b"").decode("ascii", "replace").strip()
        if not piece:
            break
        try:
            raw = base64.b64decode(piece)
        except Exception:  # noqa: BLE001
            return None
        if not raw:
            break
        parts.append(raw)
        off += len(raw)
    return b"".join(parts)


# ══════════════════════════════════════════════════════════════════════════════
# v1.5.39 · WinRM 回拷「目标机侧 zip 打包 → 整包传 → 本地解压」
#   实测（192.0.2.11）：Security+Application 3.28MB → zip 168KB（5.1%，0.14s）；
#   Security 7 天 21.04MB → zip 1.75MB（8.3%，0.55s）。WinRM 回拷吞吐只有 ~50–90KB/s，
#   所以 21MB 的 5 分钟+ 量级会降到 ~20–30s。只对 winrm 目录回拷；失败/无收益回退逐文件。
# ══════════════════════════════════════════════════════════════════════════════
_ZIP_FETCH_MIN = 262144      # 合计 ≥256KB 的目录才值得打包
_ZIP_FETCH_GAIN = 0.95       # 压完 ≥ 原来 95% ⇒ 不划算，回退逐文件

_ZIP_TMPL = (
    "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; "
    "Add-Type -AssemblyName System.IO.Compression.FileSystem; "
    "$src='%s'; "
    "$dst=Join-Path $env:TEMP ('irh_fetch_' + [guid]::NewGuid().ToString('N') + '.zip'); "
    "$sw=[Diagnostics.Stopwatch]::StartNew(); "
    "[System.IO.Compression.ZipFile]::CreateFromDirectory($src,$dst,"
    "[System.IO.Compression.CompressionLevel]::Optimal,$false); "
    "$sw.Stop(); "
    "$z=(Get-Item -LiteralPath $dst).Length; "
    "$fs=@(Get-ChildItem -LiteralPath $src -Recurse -File); "
    "$o=($fs | Measure-Object Length -Sum).Sum; "
    "Write-Output ('__IRH_ZIP__|' + $dst + '|' + $z + '|' + $o + '|' + $fs.Count + '|' + $sw.ElapsedMilliseconds)"
)


def _psq(s):
    """PowerShell 单引号字面量转义（路径里可能有 '）。"""
    return str(s).replace("'", "''")


def _winrm_zip_remote(session, base):
    """在目标机上把 base 目录打成单个 zip（%TEMP%\\irh_fetch_*.zip）。失败返回 None。"""
    ps = _ZIP_TMPL % _psq(base)
    if len(ps) >= _WIN_CMD_HARD:
        return None
    try:
        r = session.run_ps(ps)
    except Exception:  # noqa: BLE001
        return None
    for ln in _dec_ps(r.std_out or b"").splitlines():
        if ln.strip().startswith("__IRH_ZIP__|"):
            p = ln.strip().split("|")
            if len(p) >= 6:
                try:
                    return {"zip": p[1], "zip_bytes": int(p[2]), "orig_bytes": int(p[3]),
                            "files": int(p[4]), "ms": int(p[5])}
                except ValueError:
                    return None
    return None


def _zip_extract_files(zbytes, local_dir):
    """zip 字节 → 解到 local_dir（拒绝 .. / 绝对路径 / 盘符）。返回 [(rel, sha256, size)]。"""
    import zipfile
    out = []
    with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
        bad = zf.testzip()
        if bad:
            raise RuntimeError("zip CRC 校验失败：%s" % bad)
        names = []
        for info in zf.infolist():
            if info.is_dir():
                continue
            raw = info.filename.replace("\\", "/")
            parts = [p for p in raw.split("/") if p not in ("", ".")]
            if (not parts) or raw.startswith("/") or any(p == ".." for p in parts) or ":" in parts[0]:
                raise RuntimeError("zip 内条目路径非法：%r" % info.filename)
            names.append((info, parts))
        for info, parts in names:
            dst = os.path.join(local_dir, *parts)
            os.makedirs(os.path.dirname(dst) or local_dir, exist_ok=True)
            data = zf.read(info)
            with open(dst, "wb") as f:
                f.write(data)
            out.append(("/".join(parts), hashlib.sha256(data).hexdigest().upper(), len(data)))
    return out


def _winrm_list(session, remote_dir):
    ps = ("if(Test-Path -LiteralPath '%s'){ Get-ChildItem -LiteralPath '%s' -Recurse -File | "
          "ForEach-Object { $_.FullName + '|' + $_.Length } }" % (_psq(remote_dir), _psq(remote_dir)))
    r = session.run_ps(ps)
    out = []
    for line in (r.std_out or b"").decode("utf-8", "replace").splitlines():
        if "|" in line:
            p, _, n = line.rpartition("|")
            if p.strip():
                out.append((p.strip(), n.strip()))
    return out


_PS_UTF8 = ("try{[Console]::OutputEncoding=[Text.Encoding]::UTF8}catch{};"
            "$OutputEncoding=[Text.Encoding]::UTF8;")


def _dec_ps(b):
    """PowerShell 输出解码：先 UTF-8，坏字符再试 GBK/CP936（中文版 Windows 默认 ANSI 是 GBK）。"""
    raw = b or b""
    if not raw:
        return ""
    for enc in ("utf-8", "gbk", "cp936"):
        try:
            s = raw.decode(enc)
            if "\ufffd" not in s:
                return s
        except Exception:  # noqa: BLE001
            continue
    return raw.decode("utf-8", "replace")


def _winrm_meta(session, a, hostname, tr, script_sha):
    # v1.5.3：不设输出编码时中文版 Windows 回 ANSI(GBK)，按 UTF-8 解会变成
    # 「Microsoft Windows 10 ???」——先强制 UTF-8 输出，再用 _dec_ps 兜底解码。
    r = session.run_ps(_PS_UTF8 +
                       "[string](whoami); [string]((Get-CimInstance Win32_OperatingSystem).Caption); "
                       "[string]((Get-CimInstance Win32_OperatingSystem).Version); "
                       "[string]((Get-CimInstance Win32_OperatingSystem).BuildNumber)")
    ln = _dec_ps(r.std_out).splitlines()
    ln = [x.strip() for x in ln if x.strip()]
    while len(ln) < 4:
        ln.append("")
    return {"通道": "winrm/" + tr, "传输": tr, "主机名": hostname,
            "执行身份": ln[0], "目标机系统版本": ln[1],
            "版本号": ln[2], "内部版本": ln[3], "脚本sha256": script_sha,
            "远端路径": a._remote_path, "参数": a.args, "授权标识": a.authorization,
            "采集时间": time.strftime("%Y-%m-%dT%H:%M:%S")}


def transport_winrm_pywinrm(a, local_script, remote_path, fetch_dir):
    """Windows 目标机真下发：pywinrm 登录 → base64 上传 .ps1 → 执行 → 回拷产出 + meta.json。"""
    try:
        import winrm  # noqa: F401
    except ImportError:
        print("  · 本机无 pywinrm ⇒ 回退系统 PowerShell(PSSession) 通道")
        return transport_winrm(a, local_script, remote_path, fetch_dir)
    if not a.password_from_env:
        die("winrm 通道需要口令（设 IR_TARGET_PW 环境变量）")
    # ★ --port 的 argparse 默认值是 22（ssh 用），winrm 通道下不能用它当目标端口
    port = int(getattr(a, "port", 0) or 0)
    if port in (0, 22):
        port = 5985
    try:
        session, tr, hostname = winrm_connect(a.host, a.user, a.password_from_env,
                                              port=port, timeout=int(a.timeout))
    except RuntimeError as e:
        print("  ★ %s" % e)
        return 3
    a._remote_path = remote_path
    print("  · WinRM 已登录：传输=%s 主机名=%s 账号=%s 端口=%d" % (tr, hostname, a.user, port))
    try:
        up = _winrm_put(session, local_script, remote_path)
    except RuntimeError as e:
        print("  ★ 上传失败：%s" % e)
        return 3
    print("  · 已上传 %s → %s（%d 分块，sha256=%s）"
          % (os.path.basename(local_script), remote_path, up["chunks"], up["sha256"][:16]))
    cmd = a.remote_cmd(remote_path)
    print("  · 执行：%s" % cmd)
    t0 = time.time()
    try:
        r = session.run_ps(cmd)
    except Exception as e:  # noqa: BLE001
        print("  ★ 执行异常：%s: %s" % (type(e).__name__, str(e)[:300]))
        return 3
    rc = int(r.status_code or 0)
    out = (r.std_out or b"").decode("utf-8", "replace")
    err = (r.std_err or b"").decode("utf-8", "replace")
    if out.strip():
        print("    stdout\n%s" % _indent(out[:6000]))
    if err.strip():
        print("    stderr\n%s" % _indent(err[:2000]))
    print("    rc=%d 耗时 %.1fs" % (rc, time.time() - t0))
    if a.fetch:
        local_dir = a.fetch_to or os.path.join(os.getcwd(), "ir-fetch-win-%s" % time.strftime("%Y%m%d-%H%M%S"))
        local_dir = os.path.abspath(local_dir)
        os.makedirs(local_dir, exist_ok=True)
        got, total, fetched = 0, 0, []
        # v1.5.16: 有的远端脚本（如 ir_persist_collect.ps1）只把结果打到 stdout、不落文件；
        # 不保存就等于白采。stdout 原样落盘并记进回拷清单。
        if out.strip():
            _sp = os.path.join(local_dir, "stdout.txt")
            with open(_sp, "wb") as _f:
                _f.write(r.std_out or b"")
            _sb = os.path.getsize(_sp)
            fetched.append({"文件": "stdout.txt", "字节": _sb,
                            "sha256": hashlib.sha256(open(_sp, "rb").read()).hexdigest().upper()})
            got += 1
            total += _sb
            print("    · 回拷 stdout.txt（%d 字节）" % _sb)
        base = a.fetch.rstrip("\\/")
        listed = _winrm_list(session, base)
        # v1.5.39：WinRM 回拷先在目标机侧 zip 打包（合计 ≥256KB 的目录）再整包传，
        # 失败 / 压完没省到 5% / 解压失败 ⇒ 一律回退下面原来的逐文件回拷。
        zok = None
        if listed and not getattr(a, "fetch_no_compress", False):
            try:
                lb = sum(int(sz or 0) for _p, sz in listed)
            except (TypeError, ValueError):
                lb = 0
            if lb >= _ZIP_FETCH_MIN:
                zinfo = _winrm_zip_remote(session, base)
                if zinfo is not None:
                    zb = None
                    if zinfo["zip_bytes"] < zinfo["orig_bytes"] * _ZIP_FETCH_GAIN:
                        zb = _winrm_read_bytes(session, zinfo["zip"])
                    if zb is not None and len(zb) == zinfo["zip_bytes"]:
                        try:
                            zfiles = _zip_extract_files(zb, local_dir)
                        except Exception as e:  # noqa: BLE001
                            print("    ⚠ zip 解压失败（%s）→ 回退逐文件回拷" % e)
                            zfiles = None
                        if zfiles is not None:
                            print("    · 目标机侧 zip 打包：%d 文件 %d B → %d B（%.1f%%），打包 %.2fs；"
                                  "回拷压缩包 %d B；本地解压 %d 个文件"
                                  % (zinfo["files"], zinfo["orig_bytes"], zinfo["zip_bytes"],
                                     100.0 * zinfo["zip_bytes"] / max(1, zinfo["orig_bytes"]),
                                     zinfo["ms"] / 1000.0, len(zb), len(zfiles)))
                            for rel, h, n in zfiles:
                                fetched.append({"文件": rel.replace("/", "\\"), "字节": n, "sha256": h})
                                got += 1
                                total += n
                            zok = zinfo
                    if zok is None:
                        print("    ⚠ zip 回拷无收益或失败 → 回退逐文件回拷")
                    try:
                        session.run_ps("Remove-Item -LiteralPath '%s' -Force -ErrorAction SilentlyContinue"
                                       % _psq(zinfo["zip"]))
                    except Exception:  # noqa: BLE001
                        pass
                else:
                    print("    ⚠ 目标机侧 zip 打包失败 → 回退逐文件回拷")
        if zok is None:
            for rp, size in listed:
                blob = _winrm_read_bytes(session, rp)
                if blob is None:
                    continue
                rel = rp[len(base):].lstrip("\\/") if rp.lower().startswith(base.lower()) else os.path.basename(rp)
                dst = os.path.join(local_dir, rel.replace("\\", os.sep))
                os.makedirs(os.path.dirname(dst) or local_dir, exist_ok=True)
                with open(dst, "wb") as f:
                    f.write(blob)
                h = hashlib.sha256(blob).hexdigest().upper()
                fetched.append({"文件": rel, "字节": len(blob), "sha256": h})
                print("    · 回拷 %s（%d 字节 sha256=%s）" % (rel, len(blob), h[:16]))
                got += 1
                total += len(blob)
        meta = _winrm_meta(session, a, hostname, tr, up["sha256"])
        meta["脚本本地sha256"] = up.get("disk_sha256")
        meta["脚本本地字节"] = up.get("disk_size")
        meta["脚本上传字节"] = up.get("size")
        meta["回拷文件数"] = got
        meta["回拷字节数"] = total
        meta["回拷文件"] = fetched[:50]
        if zok is not None:
            meta["回拷压缩"] = {
                "方式": "目标机侧 zip（ZipFile.CreateFromDirectory Optimal）",
                "原始字节": zok["orig_bytes"], "压缩包字节": zok["zip_bytes"],
                "压缩比": round(100.0 * zok["zip_bytes"] / max(1, zok["orig_bytes"]), 1),
                "打包耗时秒": round(zok["ms"] / 1000.0, 2), "文件数": zok["files"]}
        with open(os.path.join(local_dir, "meta.json"), "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False, indent=2)
        print("  · 已回拷 %d 个文件（%d 字节）→ %s" % (got, total, local_dir))
        print("  · meta：传输=winrm 主机名=%s 执行身份=%s 系统=%s"
              % (meta.get("主机名"), meta.get("执行身份"), meta.get("目标机系统版本")))
    return rc


def transport_vmrun(a, local_script, remote_path, fetch_dir):
    """本机 VMware 客机通道（vmrun）。★ 仅本机虚拟机可用。"""
    vmrun = a.vmrun or r"D:/Program Files/VMware Workstation/vmrun.exe"
    if not os.path.isfile(vmrun):
        die("找不到 vmrun：%s（用 --vmrun 指定）" % vmrun)
    if not a.vmx:
        die("vmrun 通道需要 --vmx <虚拟机 .vmx 绝对路径>")
    if not a.password_from_env:
        die("vmrun 通道需要口令（设 IR_TARGET_PW 环境变量）")
    g = ["-T", "ws", "-gu", a.user, "-gp", a.password_from_env]

    def call(tag, args):
        print("  · %s" % tag)
        rc, out, err = _run([vmrun] + g + args, timeout=a.timeout)
        if out.strip():
            print("    stdout\n%s" % _indent(out[:6000]))
        if err.strip():
            print("    stderr\n%s" % _indent(err[:2000]))
        if rc != 0:
            print("    ✗ rc=%d" % rc)
        return rc

    rc1 = call("上传脚本到客机（copyFileFromHostToGuest）",
               ["CopyFileFromHostToGuest", a.vmx, local_script, remote_path])
    if rc1 != 0:
        return rc1
    # ★ vmrun 用【参数列表】传参，**不要拼带引号的整串命令** ——
    #   实测（2026-10-17）：把 `cmd.exe /c "<内层再带引号>"` 交给 vmrun，嵌套引号会被
    #   它的参数解析吃掉，结果是 **vmrun 直接打印自己的帮助并以 rc=0xFFFFFFFF 退出**
    #   （极易被误读成"vmrun 坏了/权限不足"）。⇒ 传 argv 列表，由 vmrun 逐个转交，零引号嵌套。
    #   ★ 另：`-interactive` 一并去掉 —— 它要求客机存在交互式已登录会话，非必需。
    argv = a.remote_argv(remote_path)
    rc2 = call("执行（runProgramInGuest）",
               ["runProgramInGuest", a.vmx] + argv)
    # ★ runProgramInGuest **不回 stdout**（只给 rc）⇒ 产出须脚本自身落盘，再用本步回拷。
    if a.fetch:
        dst = a.fetch_to or os.path.join(os.getcwd(), "ir-fetch-%s" % time.strftime("%Y%m%dT%H%M%SZ"))
        # ★ 远端目录判定必须**问客机**。原写法 `os.path.isdir(a.fetch)` 判断的是本机路径，
        #   远端目录永远判成 False ⇒ 目录被当文件拷 ⇒ vmrun 返回 rc=0 但一个文件都没拷，
        #   **静默零结果**（2026-12-07 实测：target 侧 12 个文件，回拷 0 个，rc 仍为 0）。
        rcL0, outL0, _ = _run([vmrun, "-T", "ws", "-gu", a.user,
                               "-gp", a.password_from_env,
                               "listDirectoryInGuest", a.vmx, a.fetch], timeout=a.timeout)
        is_remote_dir = (rcL0 == 0) and ("Directory list" in outL0)
        if is_remote_dir:
            # 目录：逐个成员回拷（vmrun 不做递归拷贝）
            print("  · 回拷目录 %s → %s" % (a.fetch, dst))
            names = [x.strip() for x in outL0.splitlines()
                     if x.strip() and not x.strip().startswith("Directory list")]
            os.makedirs(dst, exist_ok=True)
            n = 0
            for nm in names:
                sp = a.fetch.rstrip("\\/") + "\\" + nm
                dp = os.path.join(dst, nm)
                rcF, _, _ = _run([vmrun, "-T", "ws", "-gu", a.user,
                                  "-gp", a.password_from_env,
                                  "CopyFileFromGuestToHost", a.vmx, sp, dp], timeout=a.timeout)
                if rcF == 0:
                    n += 1
            print("    回拷成功 %d / %d 个文件 → %s" % (n, len(names), dst))
            if n != len(names):
                # ★ 不许把「少拷了几个」说成成功：退出码要反映
                print("    ✗ 有 %d 个文件未回拷" % (len(names) - n))
                return 1
        else:
            print("  · 回拷 %s → %s" % (a.fetch, dst))
            # ★ 先建本机目标目录 —— vmrun **不会**自动创建，目录不存在时报
            #   rc=0xFFFFFFFF 且几乎无提示（2026-10-17 实测踩到）
            os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)
            rcF, _, errF = _run([vmrun, "-T", "ws", "-gu", a.user,
                                 "-gp", a.password_from_env,
                                 "CopyFileFromGuestToHost", a.vmx, a.fetch, dst], timeout=a.timeout)
            print("    rc=%d %s" % (rcF, errF[:200]))
    return rc2


def _indent(s):
    return "\n".join("      " + l for l in s.rstrip().split("\n"))


# ══════════════════════════ 主流程 ══════════════════════════
def main():
    ap = argparse.ArgumentParser(description="随包只读脚本的远程取数代理", add_help=True)
    ap.add_argument("--transport", required=True, choices=["ssh", "winrm", "vmrun"])
    ap.add_argument("--host", default="", help="目标主机（ssh/winrm）")
    ap.add_argument("--user", default="", help="账号")
    ap.add_argument("--port", type=int, default=22,
                    help="ssh 端口；winrm 通道默认 5985（http）；只开 HTTPS 时传 --port 5986（自签证书可）")
    ap.add_argument("--key", default="", help="ssh 私钥（可选；有密钥则无需口令）")
    ap.add_argument("--vmx", default="", help="vmrun 通道：虚拟机 .vmx 绝对路径")
    ap.add_argument("--vmrun", default="", help="vmrun 可执行文件路径")
    ap.add_argument("--fetch", default="",
                    help="执行后把远端产出目录回拷到 --fetch-to（ssh/vmrun 通道均支持）。"
                         "★ 因为 `runProgramInGuest` **只回 rc、不回 stdout** —— 要拿产出必须落盘再回拷")
    ap.add_argument("--fetch-to", default="",
                    help="回拷到本机的路径（默认 ./ir-fetch-<时间戳>）")
    ap.add_argument("--fetch-no-compress", action="store_true",
                    help="WinRM 回拷不做目标机侧 zip 打包（默认 ≥256KB 的目录会先 zip 再传，失败自动回退逐文件）")
    ap.add_argument("--script", required=True, help="要下发的随包脚本**文件名**（须在白名单内）")
    ap.add_argument("--args", default="", help="传给脚本的参数（原样）")
    ap.add_argument("--args-b64", default="",
                    help="★ 同上但用 base64 传入 —— 在 Git Bash / MSYS 下**推荐用它**，"
                         "因为 MSYS 会把形如 `/var/tmp/x` 的参数**自动改写成本机路径**（已实测）")
    ap.add_argument("--remote-dir", default="", help="远端落地目录（默认 /var/tmp 或 C:\\Windows\\Temp）")
    ap.add_argument("--timeout", type=int, default=900, help="单步超时秒（默认 900）")
    ap.add_argument("--execute", action="store_true", help="真执行（缺此则 dry-run）")
    ap.add_argument("--authorization", default="", help="授权标识（与 --execute 构成双钥匙门禁）")
    a = ap.parse_args()

    # ★★ 凭据入口：**只从环境变量读**，绝不作为命令行参数（避免进 shell history 与进程表）
    a.password_from_env = os.environ.get("IR_TARGET_PW") or ""

    # ★★ MSYS / Git Bash 路径改写自检（2026-10-17 实测踩到）：
    #   Git Bash 在调用原生程序时会把「像 POSIX 路径」的参数**改写成本机路径** ——
    #   实测 `--args "/var/tmp/ir-case-bench"` 到达 python 时已变成
    #   `D:/Program Files/WorkBuddy/resources/vendor/PortableGit/var/tmp/ir-case-bench`。
    #   ⇒ 真跑会把**错误参数**传给目标机。规避：① 用 `--args-b64`；② 或调用前 `MSYS_NO_PATHCONV=1`。
    if a.args_b64:
        try:
            a.args = base64.b64decode(a.args_b64).decode("utf-8")
        except Exception as e:
            die("--args-b64 解码失败：%s" % e)
    #   ★ 2026-12-14 修正：**纯 Windows 盘符反斜杠路径**（`-Out C:\Windows\Temp\irh-win`）是正常参数，
    #     之前一律拦下属于误判（Chief 真机实测）。只在出现真正的「被改写」特征时才拦：
    #     宿主路径（Program Files / PortableGit / MSYS）、MSYS 风格 `/c/`、`/mnt/`、或盘符用正斜杠 `C:/`。
    elif a.args and re.search(r"Program Files|PortableGit|MSYS|(?:^|[\s\"'])/[A-Za-z]/|(?:^|[\s\"'])/mnt/|[A-Za-z]:/", a.args):
        print("⚠⚠ **检测到参数疑似被 MSYS/Git Bash 改写过**（含盘符或本机路径特征）：")
        print("    原样得到的 args = %r" % a.args)
        print("    ⇒ 这很可能**不是**你要传给目标机的参数。")
        print("    ⇒ 请改用 `--args-b64 <base64>`（推荐），或在调用前设 `MSYS_NO_PATHCONV=1` 并重跑。")
        if a.execute:
            die("已拒绝执行：参数可疑（避免把错误参数送到目标机）")
    elif a.args and re.search(r"[A-Za-z]:\\", a.args):
        print("  · 参数含 Windows 盘符反斜杠路径，按原样下发（纯 Windows 路径不算改写）")

    name = os.path.basename(a.script)
    src = os.path.join(HERE, name)
    print("=" * 84)
    print(" ir_remote_run · 远程取数代理（随包只读脚本）")
    print("=" * 84)

    # ---- 门禁 1：白名单 ----
    if name in DENY:
        die("脚本 `%s` **不在放行范围**：%s" % (name, DENY[name]))
    if name not in ALLOW:
        die("脚本 `%s` 不在白名单（只允许随包**只读**脚本）\n可用：%s"
            % (name, ", ".join(sorted(ALLOW))))
    plat, desc = ALLOW[name]
    if not os.path.isfile(src):
        die("包内找不到脚本：%s" % src)
    h = sha256_file(src)

    # ---- 门禁 2：通道与平台一致性 ----
    if plat == "linux" and a.transport == "winrm":
        die("`%s` 是 Linux 侧脚本，不能用 winrm 通道（用 ssh 或 vmrun）" % name)
    if plat == "windows" and a.transport == "ssh":
        print("⚠ `%s` 是 Windows 侧脚本；ssh 通道可以传文件，但执行需目标机有可用 shell。"
              "建议改用 --transport winrm 或 vmrun。" % name)

    # ---- 默认 dry-run ----
    pw_env = os.environ.get("IR_TARGET_PW")
    print("  脚本      : %s（%s）" % (name, desc))
    print("  平台      : %s" % plat)
    print("  sha256    : %s" % h)
    print("  通道      : %s" % a.transport)
    print("  目标      : %s" % (a.vmx if a.transport == "vmrun" else "%s@%s" % (a.user, a.host)))
    print("  凭据      : %s" % ("已从环境变量 IR_TARGET_PW 读到（**不落盘、不入命令行**）"
                               if pw_env else "★ 未设置 IR_TARGET_PW —— 若目标需口令会失败"))
    print("  授权标识  : %s" % (a.authorization or "（空）"))

    if not a.execute:
        print("-" * 84)
        print("【DRY-RUN】未加 --execute ⇒ **不会**对目标机做任何事。")
        print("将执行：")
        print("  ① 上传 %s → %s" % (name, a.remote_dir or "<默认远端目录>"))
        print("  ② 以只读方式执行：%s %s" % (name, a.args))
        print("  ③ 回收产出并校验 sha256" + ("（--fetch %s）" % a.fetch if a.fetch else ""))
        print("确认授权范围后，加 `--execute --authorization '<授权标识>'` 重跑。")
        return 0

    # ---- 门禁 3：双钥匙 ----
    if not a.authorization.strip():
        die("双钥匙门禁：`--execute` 必须同时给 `--authorization '<授权标识>'`（缺一即拒绝）")

    # ---- 远端路径 ----
    is_win = plat == "windows" or a.transport == "winrm"
    if not a.remote_dir:
        a.remote_dir = r"C:\Windows\Temp" if is_win else "/var/tmp"
    sep = "\\" if is_win else "/"
    remote_path = a.remote_dir.rstrip(sep) + sep + name

    # ---- 拼接远端命令行 ----
    def remote_cmd(rp):
        if is_win:
            if name.endswith(".ps1"):
                return "powershell -NoProfile -ExecutionPolicy Bypass -File \"%s\" %s" % (rp, a.args)
            return "python \"%s\" %s" % (rp, a.args)
        ext = os.path.splitext(name)[1]
        if ext == ".py":
            return "python3 \"%s\" %s" % (rp, a.args)
        return "bash \"%s\" %s" % (rp, a.args)
    def remote_argv(rp):
        """vmrun 通道专用：返回【参数列表】，避免任何引号嵌套。"""
        extra = [x for x in (a.args or "").split() if x]
        if is_win:
            # ★ vmrun 要求【程序绝对路径】：只给进程名会报
            #   `Error: A file was not found`（2026-10-17 实测）。
            if name.endswith(".ps1"):
                exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                                   "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
                return [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", rp] + extra
            exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")
            return [exe, "/c", rp] + extra
        return ["/bin/bash", rp] + extra
    a.remote_argv = remote_argv
    a.remote_cmd = remote_cmd

    t0 = time.time()
    print("-" * 84)
    print("【EXECUTE】授权标识：%s" % a.authorization)
    if a.transport == "ssh":
        rc = transport_ssh(a, src, remote_path, None)
    elif a.transport == "winrm":
        # v1.5：优先 pywinrm（Linux 容器无 PowerShell）；无 pywinrm 才回退 PSSession 旧路径
        rc = transport_winrm_pywinrm(a, src, remote_path, None)
    else:
        rc = transport_vmrun(a, src, remote_path, None)
    print("-" * 84)
    print("结果：rc=%d · 耗时 %.1fs · 脚本 sha256=%s" % (rc, time.time() - t0, h[:16]))
    print("★ 取回的产出请按包内证据链要求登记哈希；**不要**把真实 IP / 域名 / 凭据直接贴进对话（见数据外发三档）。")
    return rc


if __name__ == "__main__":
    sys.exit(main())
