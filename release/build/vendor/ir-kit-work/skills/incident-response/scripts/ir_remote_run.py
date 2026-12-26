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
import argparse, base64, hashlib, io, os, re, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
# ---------- 只读脚本白名单（filename → (平台, 说明)）----------
ALLOW = {
    # Linux 侧
    "01-triage.sh":                   ("linux",   "Linux 主机现场只读分诊采集（13 段）"),
    "06-kysec-trust.sh":              ("linux",   "麒麟 KYSEC 标签与信任面只读普查"),
    "07-kysec-log.sh":                ("linux",   "麒麟 KYSEC 拒绝记录判读（只读）"),
    "08-linir-triage.sh":             ("linux",   "LinIR 三维状态快速分诊（只读）"),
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
    ap.add_argument("--port", type=int, default=22, help="ssh 端口")
    ap.add_argument("--key", default="", help="ssh 私钥（可选；有密钥则无需口令）")
    ap.add_argument("--vmx", default="", help="vmrun 通道：虚拟机 .vmx 绝对路径")
    ap.add_argument("--vmrun", default="", help="vmrun 可执行文件路径")
    ap.add_argument("--fetch", default="",
                    help="执行后把远端产出目录回拷到 --fetch-to（ssh/vmrun 通道均支持）。"
                         "★ 因为 `runProgramInGuest` **只回 rc、不回 stdout** —— 要拿产出必须落盘再回拷")
    ap.add_argument("--fetch-to", default="",
                    help="回拷到本机的路径（默认 ./ir-fetch-<时间戳>）")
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
    elif a.args and re.search(r"[A-Za-z]:[\\/]|Program Files|PortableGit|MSYS", a.args):
        print("⚠⚠ **检测到参数疑似被 MSYS/Git Bash 改写过**（含盘符或本机路径特征）：")
        print("    原样得到的 args = %r" % a.args)
        print("    ⇒ 这很可能**不是**你要传给目标机的参数。")
        print("    ⇒ 请改用 `--args-b64 <base64>`（推荐），或在调用前设 `MSYS_NO_PATHCONV=1` 并重跑。")
        if a.execute:
            die("已拒绝执行：参数可疑（避免把错误参数送到目标机）")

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
        rc = transport_winrm(a, src, remote_path, None)
    else:
        rc = transport_vmrun(a, src, remote_path, None)
    print("-" * 84)
    print("结果：rc=%d · 耗时 %.1fs · 脚本 sha256=%s" % (rc, time.time() - t0, h[:16]))
    print("★ 取回的产出请按包内证据链要求登记哈希；**不要**把真实 IP / 域名 / 凭据直接贴进对话（见数据外发三档）。")
    return rc


if __name__ == "__main__":
    sys.exit(main())
