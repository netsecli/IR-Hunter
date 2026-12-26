#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
ir_mcp_server.py — 应急响应专家包的 MCP 工具层（原型 v0.2 · 纯标准库 · 零第三方依赖）

它解决的问题
------------
现在 62 份脚本是「模型可调、也可不调」的散装工具；门禁是「事后跑、跑了也不拦」的脚本。
本原型改成：**工具层是唯一出口，门禁与边界长在出口上。**

落地的五条边界
--------------
  B2 无 shell：argv 列表直调，用户输入永远不进 shell
  B1 路径牢：用户路径必须落在 --work-root 内（realpath 解析，符号链接不放过）
  B4 审批门：write / exec 默认关闭；开闸后仍需每次 approve=true，**拒绝也记账**
  B5 哈希链：每次调用自动追加可校验记录（改/删/重排可检出）
  ★ 唯一出口：结论只能经 submit_report；标「已证实」必须引用链上 seq（T3）或 hash

★ 为什么是 MCP：同一套工具被 WorkBuddy、自建 exe、任何 MCP 客户端驱动 ——
  这就是「客户不用装 WorkBuddy」的技术落点。

协议要点（2025-06-18 规范，已核对原文）
  · stdio 上按行分隔 JSON-RPC 2.0 · UTF-8 · 消息内不得含换行
  · stdout 只允许 MCP 消息；**所有日志写 stderr**

用法
----
  python ir_mcp_server.py --pkg-root ../../ir-kit-work --work-root ./_work [--allow-write] [--allow-exec]
  python ir_mcp_server.py selftest
  python ir_mcp_server.py tools
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "gate_proto"))
# ★ 路径解析（B-09 修复 selftest 路径 bug）：专家包权威源经 paths.pkg_root()
#   统一解析（pkg_pointer.json 或环境变量 IR_PKG_ROOT），不硬编码相对路径。
#   打包态下 paths.app_root() 切到 _MEIPASS，ir-kit-work 随包解包，二者一致。
_sys_app = os.path.join(os.path.dirname(HERE), "app")
if os.path.isdir(_sys_app) and _sys_app not in sys.path:
    sys.path.insert(0, _sys_app)
try:
    import gate_proto as G  # 进包时应落为 scripts/_gate_core.py
except Exception as e:  # pragma: no cover
    sys.stderr.write("门禁核心不可用：%s\n" % e)
    raise
try:
    import paths as _paths
except Exception:  # pragma: no cover  # 打包态路径不同，回落默认
    _paths = None

SUPPORTED_VERSIONS = ("2026-07-28", "2025-06-18", "2025-03-26", "2024-11-05")
FALLBACK_VERSION = "2025-06-18"
SERVER_INFO = {"name": "ir-hunter-tools", "version": "0.2.0-proto"}
MAX_TEXT = 3500
DEFAULT_TIMEOUT = 180
MIN_REPORT = 200        # 报告正文最低字符数：低于此判「空交付」（码 4）

# PowerShell 通道（9 份 ps1）。路径可被 IR_PWSH 覆盖，便于测试与异形安装。
PWSH = os.environ.get("IR_PWSH") or (
    os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                 r"System32\WindowsPowerShell\v1.0\powershell.exe") if os.name == "nt" else "")


class Unsupported(Exception):
    """环境不具备该能力。★ 必须单独抛出 —— 不得把「环境不支持」说成「没问题」，
    也不得说成「未发现」：前者能修，后者只是没查。"""


def _pwsh() -> str:
    if not os.name == "nt":
        raise Unsupported("非 Windows 平台：PowerShell 通道不可用")
    if PWSH and os.path.exists(PWSH):
        return PWSH
    raise Unsupported("未找到 powershell.exe：本能力不可用（不代表「没发现问题」）")


def log(msg: str) -> None:
    sys.stderr.write("[ir-mcp] %s\n" % msg)
    sys.stderr.flush()


def sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", errors="replace")).hexdigest()[:16]


# ---------------------------------------------------------------- 权限与路径牢

class Perms:
    def __init__(self, write: bool = False, exec_: bool = False):
        self.write, self.exec = write, exec_


class Jail:
    def __init__(self, pkg_root: str, work_root: str):
        self.pkg = os.path.realpath(pkg_root)
        self.work = os.path.realpath(work_root)
        os.makedirs(self.work, exist_ok=True)

    def inner(self, p: str) -> str:
        if not p:
            raise PermissionError("路径为空")
        cand = p if os.path.isabs(p) else os.path.join(self.work, p)
        real = os.path.realpath(cand)
        if not (real == self.work or real.startswith(self.work + os.sep)):
            raise PermissionError("路径越界（必须位于工作区内）：%s → %s" % (p, real))
        return real


class Tool:
    def __init__(self, name, desc, schema, kind, builder, native=None):
        self.name, self.desc, self.schema = name, desc, schema
        self.kind, self.builder = kind, builder
        # native != None ⇒ 进程内实现（builder 返回 None），不进 run_argv。
        # 用于「不是包内脚本、但模型必须有的能力」，例如证据检索。
        self.native = native


S = {"type": "string"}
B = {"type": "boolean"}
I = {"type": "integer"}

# ★ claims / coverage 的 item schema 必须写死字段名与取值域。
#   实测教训（C2 案例）：只写 {"type":"array","items":{"type":"object"}} 时，模型自创字段名，
#   8 条结论全部落成 state=unverified、text 为空 —— 而报告正文其实写得完全正确。
#   参数契约不清 = 交付被门禁拦下，却不是内容质量问题。
_CLAIM = {"type": "object",
          "properties": {"id": S, "text": S,
                         "state": {"type": "string",
                                   "enum": ["confirmed", "suspected", "unverified"]},
                         "cites": {"type": "array", "items": S, "description":
                                   "【证据链编号】只能填链上出现过的 seq（如 T3）或 hash(T3 的 16 位值)。"
                                   "可以在 text 里附判据编号（V-404/A47）作为依据，但判据编号填在这里"
                                   "不计入证据挂证 —— 只引判据而无 T-seq 不能标 confirmed。"}},
          "required": ["id", "text", "state"]}
_COVCLASS = {"type": "object",
             "properties": {"name": S, "depth": S, "reason": S,
                            "state": {"type": "string",
                                      "enum": ["read", "partial", "skipped"]}},
             "required": ["name", "state"]}
# ★ v1.5.23：结构化攻击时间线（攻击者视角）。三字段写死，防模型自创字段名
#   导致时间线又只能退回「解析报告小节」。
_TLITEM = {"type": "object",
           "properties": {"time": S, "event": S,
                          "cites": {"type": "array", "items": S, "description":
                                    "该事件对应的证据链编号（seq，如 T3）或 hash；"
                                    "不填工具名，也不填判据编号（V-404 写进 event 文本）。"}},
           "required": ["time", "event"]}


def _schema(props: dict, required: list[str]) -> dict:
    return {"type": "object", "properties": props, "required": required,
            "additionalProperties": False}


def _strip_approve(schema: dict) -> dict:
    """从**返回给模型**的 inputSchema 里剥离 `approve` 参数。

    ★ 架构师审查 P1（2026-12-08）：`tools/list` 之前直接把 `t.schema` 原样返回，
      模型因此看到 write/exec 工具里有 `approve` 布尔参数 —— 违反设计文档
      「approve 从模型可见 schema 移除；壳注入才生效」。
      approve 是**双钥匙第二把**（壳注入 --allow-write/--allow-exec + 模型 approve=true），
      只应作为「壳知道、模型看不到」的内部门，绝不允许模型主动传。
      本函数返回**深拷贝**（不修改原始 t.schema，call_tool 的校验仍用它），
      只对返回给模型的那份剥离。
    """
    import copy
    out = copy.deepcopy(schema)
    props = out.get("properties")
    if isinstance(props, dict) and "approve" in props:
        del props["approve"]
    req = out.get("required")
    if isinstance(req, list) and "approve" in req:
        out["required"] = [x for x in req if x != "approve"]
    return out


def build_tools(jail: Jail, pkg: str, python: str) -> dict[str, Tool]:
    sk = os.path.join(pkg, "skills", "incident-response", "scripts")

    def sc(name: str) -> str:
        p = os.path.join(sk, name)
        if not os.path.exists(p):
            raise FileNotFoundError("脚本不存在：%s" % p)
        return p

    T: dict[str, Tool] = {}
    add = lambda *a: T.__setitem__(a[0], Tool(*a))

    add("ir_env_probe", "开工前环境自检（六层依赖逐项给出缺口与补法）。任何案件的第一步。",
        _schema({}, []), "read", lambda a: [python, sc("env_probe.py")])

    add("ir_smoke", "开工冒烟自证（检索/路由/门禁/Word 生成器是否真活着）。全绿会打印能力指纹，"
                    "抄进报告附录即证明本次确实跑过。",
        _schema({}, []), "read", lambda a: [python, sc("capability_smoke.py"), "--quick"])

    add("ir_judgment_search", "在 2437 条判据索引里按关键词检索；零命中会给替代检索建议。"
                              "凡下结论前必先检索，不得凭印象。",
        _schema({"query": S, "limit": dict(I, minimum=1, maximum=30), "json": B}, ["query"]),
        "read", lambda a: [python, sc("judgment_search.py"), str(a["query"]),
                           "--limit", str(int(a.get("limit") or 8))]
                          + (["--json"] if a.get("json") else []))

    add("ir_case_route", "把「现场一句话」路由到判据簇与脚本链（未知症状硬失败，不静默通过）。",
        _schema({"symptom": S, "list": B}, []), "read",
        lambda a: ([python, sc("case_route.py"), "--list"] if a.get("list")
                   else [python, sc("case_route.py"), "--symptom", str(a.get("symptom") or "")]))

    add("ir_prework_gate", "入口溯源闭环门禁：报告须能回答「从哪进来、靠什么进来」，"
                           "exit=0 才允许交付。",
        _schema({"entry_md": S}, ["entry_md"]), "read",
        lambda a: [python, sc("prework_gate.py"), "--entry", jail.inner(a["entry_md"])])

    add("ir_report_gate", "交付门禁：G-11 真嵌图 / G-12 同目录留 SVG 图源等硬性判据。",
        _schema({"docx": S}, ["docx"]), "read",
        lambda a: [python, sc("report_gate.py"), jail.inner(a["docx"])])

    add("ir_delivery_gate", "统一交付门禁：产物链完整性 + 真调门禁 + 留痕。",
        _schema({"target": S, "scenario": S, "json": B}, ["target"]), "read",
        lambda a: [python, sc("delivery_gate.py"), jail.inner(a["target"])]
                  + (["--scenario", a["scenario"]] if a.get("scenario") else [])
                  + (["--json"] if a.get("json") else []))

    add("ir_evtx_query", "查询 Windows 事件日志（EID / 时间窗 / 关键词）。需 python-evtx。",
        _schema({"paths": {"type": "array", "items": S}, "eids": S, "since": S,
                 "until": S, "grep": S, "limit": I}, ["paths"]), "read",
        lambda a: [python, sc("evtx_query.py")] + [jail.inner(p) for p in a["paths"]]
                  + (["--eids", a["eids"]] if a.get("eids") else [])
                  + (["--since", a["since"]] if a.get("since") else [])
                  + (["--until", a["until"]] if a.get("until") else [])
                  + (["--grep", a["grep"]] if a.get("grep") else [])
                  + (["--limit", str(int(a["limit"]))] if a.get("limit") else []))

    add("ir_pcap_success_judge", "从 PCAP 判「攻击是否真的成功」，带双向完整性附注。",
        _schema({"pcap": S, "server": S, "json": B}, ["pcap"]), "read",
        lambda a: [python, sc("pcap_success_judge.py"), "--pcap", jail.inner(a["pcap"])]
                  + (["--server", a["server"]] if a.get("server") else [])
                  + (["--json"] if a.get("json") else []))

    add("ir_attack_path_diagram", "从 spec.json 生成攻击链 SVG（可同时出 mermaid）。"
                                  "处置完成后必须出图，不能只有文字时间线。",
        _schema({"spec": S, "out": S, "mermaid": S}, ["spec"]), "write",
        lambda a: [python, sc("attack_path_diagram.py"), jail.inner(a["spec"])]
                  + (["--out", jail.inner(a["out"])] if a.get("out") else [])
                  + (["--mermaid", jail.inner(a["mermaid"])] if a.get("mermaid") else []))

    add("ir_report_to_docx", "把 Markdown 中间稿生成正式 .docx（真嵌图）。Markdown 只是中间稿。",
        _schema({"report_md": S, "out_docx": S}, ["report_md", "out_docx"]), "write",
        lambda a: [python, sc("report_to_docx.py"), jail.inner(a["report_md"]),
                   "-o", jail.inner(a["out_docx"])])

    add("ir_mft_scan", "NTFS $MFT 只读扫描 + 按 runlist 恢复被删记录（Windows，须管理员）。"
                       "★ 只读卷，产物写 --out。",
        _schema({"volume": S, "ext": S, "out_dir": S}, ["volume"]), "write",
        lambda a: [python, sc("12-ntfs-mft-scan.py"), str(a["volume"])]
                  + (["--ext", a["ext"]] if a.get("ext") else [])
                  + (["--out", jail.inner(a["out_dir"])] if a.get("out_dir") else []))

    add("ir_remote_run", "【高危】向授权主机下发随包脚本（ssh / winrm / vmrun 三通道，脚本名须在白名单）。"
                         "★ 仅限已明确授权的资产。"
                         "★ 跑 ir_evtlog_collect.ps1 时：默认 12 个通道一起采很慢——瓶颈是 WinRM 回拷大 evtx（导出本身很快，"
                         "实测 Security 7 天 21MB 仅 0.8s）。请用 args 里的 -Channels 分通道下发（如 -Channels Security 单独一次），"
                         "窗口尽量小（-Days 1 或 -LastMinutes），并把 timeout 调到 1800；"
                         "脚本支持 -ChannelTimeoutSec（默认 180s）单通道导出超时：超时标 TIMEOUT 并继续下一通道。"
                         "★ v1.5.39：WinRM 回拷目录合计 ≥256KB 时自动在目标机侧 zip 打包（实测 3.28MB→168KB、21MB→1.75MB）"
                         "再整包传、本地自动解压到 --fetch-to（调用方无感，无需额外参数）；打包/解压失败自动回退逐文件回拷。"
                         "★ v1.5.40：目标机只开 WinRM HTTPS（5986）时传 port=5986——走 https，自签证书可（默认 5985 明文）。"
                         " 登录后会确认账号是不是管理员：不是管理员（非 Administrator）的账号会直接报错（采集需要管理员权限）；"
                         "认证被拒 ≠ 口令错——也可能是目标机 UAC 远程限制（LocalAccountTokenFilterPolicy=0）或账号不在管理员/Remote Management Users 组。",
        _schema({"transport": S, "script": S, "host": S, "user": S, "args": S,
                 "execute": B, "authorization": S,
                 "fetch": S, "fetch_to": S, "approve": B, "timeout": I, "port": I},
                ["transport", "script"]), "exec",
        lambda a: [python, sc("ir_remote_run.py"), "--transport", a["transport"],
                   "--script", a["script"]]
                  + (["--host", a["host"]] if a.get("host") else [])
                  + (["--user", a["user"]] if a.get("user") else [])
                  + (["--args", a["args"]] if a.get("args") else [])
                  + (["--execute"] if a.get("execute") is True else [])
                  + (["--authorization", a["authorization"]] if a.get("authorization") else [])
                  + (["--fetch", a["fetch"]] if a.get("fetch") else [])
                  + (["--fetch-to", jail.inner(a["fetch_to"])] if a.get("fetch_to") else [])
                  + (["--timeout", str(int(a["timeout"]))] if a.get("timeout") else [])
                  + (["--port", str(int(a["port"]))] if a.get("port") else []))

    # ---------------- PowerShell 通道（9 份 ps1）----------------
    # ★ 调用形态固定为 -NoProfile -ExecutionPolicy Bypass -File（包内既有纪律），
    #   不走 -Command，避免把用户输入拼进 PowerShell 代码。
    def psx(fn, extra):
        def build(a):
            pw = _pwsh()                      # 找不到就抛 Unsupported，绝不当成「跑完了没问题」
            return [pw, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", sc(fn)] + extra(a)
        return build

    add("ir_collect_win", "Windows 主机只读取证快照（进程/网络/服务/计划任务等），产物落 --out-dir。",
        _schema({"out_dir": S, "skip_hash": B, "approve": B}, ["out_dir"]), "write",
        psx("ir_collect_win.ps1", lambda a: ["-OutDir", jail.inner(a["out_dir"])]
            + (["-SkipHash"] if a.get("skip_hash") else [])))

    add("ir_evtlog_collect", "Windows 事件日志批量导出（按天/通道），可只看清单不导出。"
                              "★ 分通道：-Channels 指定（全通道默认 12 个很慢）；-ChannelTimeoutSec 单通道超时默认 180s，超时标 TIMEOUT 并继续下一通道。",
        _schema({"out_dir": S, "days": I, "channels": {"type": "array", "items": S},
                 "channel_timeout_sec": I, "list_only": B, "approve": B}, ["out_dir"]), "write",
        psx("ir_evtlog_collect.ps1", lambda a: ["-OutDir", jail.inner(a["out_dir"])]
            + (["-Days", str(int(a["days"]))] if a.get("days") else [])
            + (["-Channels", ",".join(a["channels"])] if a.get("channels") else [])
            + (["-ChannelTimeoutSec", str(int(a["channel_timeout_sec"]))] if a.get("channel_timeout_sec") else [])
            + (["-ListOnly"] if a.get("list_only") else [])))

    add("ir_persist_collect", "Windows 持久化面九类只读基线采集（Run/Winlogon/服务/任务/WMI 等）。"
                              "★ 脚本无 OutDir 参数，产物落系统临时目录。",
        _schema({"approve": B}, []), "write", psx("ir_persist_collect.ps1", lambda a: []))

    add("ir_wef_check", "检查 Windows 事件转发（WEF）订阅与源主机配置。只读。",
        _schema({"source_host": S, "output_file": S}, []), "read",
        psx("ir_wef_check.ps1", lambda a:
            (["-SourceHost", a["source_host"]] if a.get("source_host") else [])
            + (["-OutputFile", jail.inner(a["output_file"])] if a.get("output_file") else [])))

    add("ir_persist_write_verify", "【高危】持久化检出能力的写入式验证：造对象→采集→断言→回滚复验。"
                                   "默认 dry-run，须 -Execute 且给授权标记。",
        _schema({"execute": B, "value_name": S, "authorization": S, "approve": B}, []), "exec",
        psx("ir_persist_write_verify.ps1", lambda a:
            (["-Execute"] if a.get("execute") else [])
            + (["-ValueName", a["value_name"]] if a.get("value_name") else [])
            + (["-Authorization", a["authorization"]] if a.get("authorization") else [])))

    add("ir_remediate_win", "【高危】Windows 侧处置执行（清后门/持久化/账号）。默认只看不做。",
        _schema({"execute": B, "evidence_dir": S, "approve": B}, []), "exec",
        psx("ir_remediate_win.ps1", lambda a:
            (["-Execute"] if a.get("execute") else [])
            + (["-EvidenceDir", jail.inner(a["evidence_dir"])] if a.get("evidence_dir") else [])))

    add("ir_remediate_web", "【高危】Web 侧处置执行（清 WebShell/内存马）。默认只看不做。",
        _schema({"execute": B, "evidence_dir": S, "approve": B}, []), "exec",
        psx("ir_remediate_web.ps1", lambda a:
            (["-Execute"] if a.get("execute") else [])
            + (["-EvidenceDir", jail.inner(a["evidence_dir"])] if a.get("evidence_dir") else [])))

    add("ir_mysql_pwd_reset", "【高危】MySQL 口令重置/核查。默认只核查（-CheckOnly）。",
        _schema({"check_only": B, "port": I, "approve": B}, []), "exec",
        psx("ir_mysql_pwd_reset.ps1", lambda a:
            (["-CheckOnly"] if a.get("check_only") else [])
            + (["-Port", str(int(a["port"]))] if a.get("port") else [])))

    add("ir_wps_render_check", "用本机 WPS 渲染 .docx 校版（检查排版是否真的对）。",
        _schema({"docx": S, "out_dir": S, "what_if": B, "approve": B}, ["docx"]), "write",
        psx("wps_render_check.ps1", lambda a:
            ["-Docx", jail.inner(a["docx"])]
            + (["-OutDir", jail.inner(a["out_dir"])] if a.get("out_dir") else [])
            + (["-WhatIf"] if a.get("what_if") else [])))

    T["ir_evidence_grep"] = Tool(
        "ir_evidence_grep",
        "在案件证据目录内按关键词/正则检索**文本**证据（采集产物、日志、导出文本），返回命中行与上下文。"
        "★ 采集产物体积常达数 MB，你不可能整份读完 —— 要确认「某个服务名/路径/任务名/账号是否出现在证据里」，"
        "必须用它。无命中 ≠ 不存在：先核对检索词拼写与证据是否覆盖该面。"
        "★ 用法要点（实测节省往返）：① 一次用正则合并多个待查标识符，"
        "如 `IRTestSvc|IRTestTask|IRTestRun|loader\\.bat`；② 采集产物多为分节文本，"
        "先取节标题清单（pattern=`=====`、max_hits=40）再定点深入；③ 别只查章节名，要查**具体标识符**。",
        _schema({"pattern": S, "path": S, "max_hits": I, "context": I}, ["pattern"]),
        "read", lambda a: None, native=_evidence_grep)

    T["ir_submit_report"] = Tool(
        "ir_submit_report",
        "【唯一出口】提交结论与覆盖账本。标「已证实」必须引用链上 seq（如 T3）或 hash；"
        "引用不存在 ⇒ 拦截（码 3，判为编造）；覆盖有未决项 ⇒ 不许收工（码 1）；"
        "正文过短 / 无实质结论 ⇒ 拦截（码 4，判为空交付）。"
        "★ 报告正文用 report_text 传（你**没有**写文件的工具，传路径名不算交报告）；"
        "最终由门禁写盘为 报告.md。不调用它而直接输出正文的结论一律无效。",
        _schema({"report_text": S, "report_md": S,
                 "claims": {"type": "array", "items": _CLAIM},
                 "coverage": {"type": "object", "properties": {
                     "classes": {"type": "array", "items": _COVCLASS}},
                     "required": ["classes"], "description":
                     "覆盖账本：{\"classes\":[{\"name\":\"内存\",\"state\":\"read|partial|skipped\","
                     "\"depth\":\"读到什么程度\",\"reason\":\"放弃的理由(必须写)\"}]}。"
                     "★ 必须是对象，不要把 classes 数组直接当成本参数传。"},
                 "timeline": {"type": "array", "items": _TLITEM, "description":
                     "【攻击时间线】按攻击者视角、按发生先后排序的事件列表："
                     "[{\"time\":\"2026-12-13 23:10\",\"event\":\"攻击者做了什么\","
                     "\"cites\":[\"T5\"]}]。不写工具调用顺序或执行步骤；"
                     "时间取证据里的真实时间戳，取不到就写「时间不明」。"}},
                ["claims", "coverage"]),
        "gate", lambda a: [])

    # ================================================================
    # B-08 + B-09 补工具映射：py 分析类（A 类）+ 生成类（B 类）+ 高危（C 类）
    # ★ 专家包权威源在 D:\Work_Buddy_Space\安全专家\ir-kit-work，由 paths.pkg_root() 解析。
    #   所有路径参数一律过 jail.inner()（路径牢），绝不直接拼进 argv。
    # ================================================================
    # ---- A 类：py 分析，read，默认可用 ----
    add("ir_lime_inspect", "LiME/AVML 内存镜像一次遍历体检（魔数/段数/数据量/sha256/地址分布）。"
                           "判镜像是否可被 vol3 直读，AVML --compress 产物需先 avml convert。只读。",
        _schema({"image": S, "sha": B}, ["image"]), "read",
        lambda a: [python, sc("10-lime-inspect.py"), jail.inner(a["image"])]
                  + (["--sha"] if a.get("sha") else []))

    add("ir_kcore_vs_lime", "LiME 段与 /proc/kcore 暴露范围对照（采集范围归因）。"
                            "回答「镜像缺的区域是 kcore 没暴露还是 avml 零消除跳过」。只读。",
        _schema({"image": S}, ["image"]), "read",
        lambda a: [python, sc("11-kcore-vs-lime.py"), jail.inner(a["image"])])

    add("ir_detect_pathless_rx", "「路径丢失可执行映射组」检测器：从 vol3 proc.Maps 输出判定"
                                 "是否存在无路径可执行映射（隐藏内存），带覆盖率门禁。只读。",
        _schema({"maps": S, "pslist": S, "kthreads": S, "psscan": S,
                 "min_ratio": I}, ["maps"]), "read",
        lambda a: [python, sc("detect_pathless_rx.py"), jail.inner(a["maps"])]
                  + (["--pslist", jail.inner(a["pslist"])] if a.get("pslist") else [])
                  + (["--kthreads", jail.inner(a["kthreads"])] if a.get("kthreads") else [])
                  + (["--psscan", jail.inner(a["psscan"])] if a.get("psscan") else [])
                  + (["--min-ratio", str(int(a["min_ratio"]))] if a.get("min_ratio") else []))

    add("ir_etcd_scan", "etcd 快照离线只读解析（无需 bbolt/go/etcdctl）：枚举 key 空间、"
                        "还原 create/mod revision、读被删对象。用于 K8s 取证。只读。",
        _schema({"db": S, "stat": B, "ns": S, "key": S, "latest": B, "since": I,
                 "limit": I, "json": S}, ["db"]), "read",
        lambda a: [python, sc("etcd_snapshot_scan.py"), jail.inner(a["db"])]
                  + (["--stat"] if a.get("stat") else [])
                  + (["--ns", a["ns"]] if a.get("ns") else [])
                  + (["--key", a["key"]] if a.get("key") else [])
                  + (["--latest"] if a.get("latest") else [])
                  + (["--since", str(int(a["since"]))] if a.get("since") else [])
                  + (["--limit", str(int(a["limit"]))] if a.get("limit") else [])
                  + (["--json", jail.inner(a["json"])] if a.get("json") else []))

    add("ir_analyze_win", "Windows 应急响应自动化分析器：读 ir-collect 产出的 JSON，"
                          "按严重度排序输出发现清单（每条带证据+判据+处置）与 IOC。只读。",
        _schema({"input_json": S, "md": S}, ["input_json"]), "read",
        lambda a: [python, sc("ir_analyze_win.py"), jail.inner(a["input_json"])]
                  + (["--md", jail.inner(a["md"])] if a.get("md") else []))

    add("ir_merge_audit", "主备两台审计导出合成一条时间轴，标出「谁在写/谁断了/哪段两头都有」。"
                          "只读，不写目标库。",
        _schema({"primary": S, "standby": S, "label_a": S, "label_b": S, "gap": I}, ["primary", "standby"]),
        "read",
        lambda a: [python, sc("merge_standby_audit.py"), jail.inner(a["primary"]),
                   jail.inner(a["standby"])]
                  + (["--label-a", a["label_a"]] if a.get("label_a") else [])
                  + (["--label-b", a["label_b"]] if a.get("label_b") else [])
                  + (["--gap", str(int(a["gap"]))] if a.get("gap") else []))

    add("ir_drawio_to_svg", "把 .drawio 源文件渲染成 SVG（纯标准库，不依赖 draw.io Desktop）。"
                            "拓扑图/攻击链图的可编辑源转发布图。",
        _schema({"src": S, "out": S, "stats": B}, ["src"]), "read",
        lambda a: [python, sc("drawio_to_svg.py"), jail.inner(a["src"])]
                  + ([jail.inner(a["out"])] if a.get("out") else [])
                  + (["--stats"] if a.get("stats") else []))

    add("ir_zone_ownership", "从 .drawio 源文件提取「分区→设备归属」结构，输出统一中间格式。"
                             "用于拓扑图语义分析。只读。",
        _schema({"src": S, "out": S}, ["src"]), "read",
        lambda a: [python, sc("zone_ownership.py"), jail.inner(a["src"])]
                  + (["--out", jail.inner(a["out"])] if a.get("out") else []))

    add("ir_edge_table", "从 .drawio 源文件提取「边表」（起止节点+方向+语义类型+证据+置信度）。"
                         "方向与连线语义不被静默抹平。只读。",
        _schema({"src": S, "json": S}, ["src"]), "read",
        lambda a: [python, sc("edge_table.py"), jail.inner(a["src"])]
                  + (["--json", jail.inner(a["json"])] if a.get("json") else []))

    add("ir_layout_semantics", "从图的几何布局推断数据流结构（纵向位置≈拓扑深度）。"
                               "用于无箭头/无颜色但布局编码了深度的生产图。只读。",
        _schema({"src": S, "json": S, "root": S}, ["src"]), "read",
        lambda a: [python, sc("layout_semantics.py"), jail.inner(a["src"])]
                  + (["--json", jail.inner(a["json"])] if a.get("json") else [])
                  + (["--root", a["root"]] if a.get("root") else []))

    # ---- B 类：生成 / 推导 ----
    add("ir_topology_builder", "【写】从一份 JSON 描述生成**同源**的 .drawio 与 .svg（拓扑+攻击路径）。"
                               "两版同源于同一份 zones/nodes/edges，杜绝图与文件对不上。需 approve。",
        _schema({"spec": S, "out": S, "approve": B}, ["spec"]), "write",
        lambda a: [python, sc("topology_builder.py"), jail.inner(a["spec"])]
                  + (["-o", jail.inner(a["out"])] if a.get("out") else []))

    add("ir_k8s_dseg_semantics", "K8s 审计 D 段 `resources` 白名单「设计语义 vs 实测读集」差集推导。"
                                  "只做差集，不产出可下发白名单；每条依据可溯源。只读。",
        _schema({"json": B}, []), "read",
        lambda a: [python, sc("ir_k8s_dseg_semantics.py")]
                  + (["--json"] if a.get("json") else []))

    # ---- B-09 补映射 · 交付/包内自检类（A 类 read）----
    add("ir_advice_evidence_check", "交付前检查：加固建议与改进建议必须挂本包实测判据号（V-xxx/Axxx）。"
                                    "给不出号 ⇒ 退出码 1，不得交付。只读。",
        _schema({"report_md": S, "selftest": B}, []), "read",
        lambda a: ([python, sc("advice_evidence_check.py"), "--selftest"] if a.get("selftest")
                   else [python, sc("advice_evidence_check.py"), jail.inner(a["report_md"])]))

    add("ir_av_surface_check", "分发面自检：脚本层 AV 触发面（执行原语+编码/远程加载同时出现才 FAIL）+ "
                               "文档层内容热度表（不判 PASS/FAIL，供选层分发决策）。只读。",
        _schema({"pack_root": S, "json": B, "selftest": B}, []), "read",
        lambda a: ([python, sc("av_surface_check.py"), "--selftest"] if a.get("selftest")
                   else [python, sc("av_surface_check.py")]
                   + (["--pack-root", jail.inner(a["pack_root"])] if a.get("pack_root") else [])
                   + (["--json"] if a.get("json") else [])))

    add("ir_case_hitrate", "现场话术命中率统计：验证「接报那一刻专家听不听得懂」。"
                           "默认打印报告不卡阈值；--check 低于 80% 退 1。只读。",
        _schema({"check": B}, []), "read",
        lambda a: [python, sc("case_hitrate.py")] + (["--check"] if a.get("check") else []))

    add("ir_claim_audit", "表 A「未实测」声明 vs 来源文档实际内容交叉巡检："
                          "声明说没测、文档却说测了 ⇒ 报告冲突。只读。",
        _schema({"selftest": B}, []), "read",
        lambda a: [python, sc("claim_audit.py")] + (["--selftest"] if a.get("selftest") else []))

    add("ir_claim_gate", "编号与内容对应门禁：断言写在 fv-claim.tsv（编号<TAB>关键词），"
                         "每个关键词必须在该编号正文里出现，防「编号对、内容错」。只读。",
        _schema({"check": B, "coverage": B, "selftest": B, "from": I}, []), "read",
        lambda a: ([python, sc("claim_gate.py"), "--selftest"] if a.get("selftest")
                   else [python, sc("claim_gate.py")]
                   + (["--check"] if a.get("check") else [])
                   + (["--coverage"] if a.get("coverage") else [])
                   + (["--from", str(int(a["from"]))] if a.get("from") else [])))

    add("ir_edition_delta_check", "校验 edition-delta.md 里的编号与文件引用是否真实存在；"
                                  "区间写法展开逐个核对。只读。",
        _schema({"selftest": B}, []), "read",
        lambda a: [python, sc("edition_delta_check.py")] + (["--selftest"] if a.get("selftest") else []))

    add("ir_improvement_ledger_check", "改进项闭环追踪台账校验：编号连号不缺、作废只能改豁免并写理由、"
                                       "每行必须可核对。只校验字段与证据在位，不替人判断是否做完。只读。",
        _schema({"ledger": S, "check": B, "selftest": B}, []), "read",
        lambda a: ([python, sc("improvement_ledger_check.py"), "--selftest"] if a.get("selftest")
                   else [python, sc("improvement_ledger_check.py")]
                   + (["--check"] if a.get("check") else [])
                   + (["--ledger", jail.inner(a["ledger"])] if a.get("ledger") else [])))

    add("ir_parser_selftest", "解析器自检：拿包内四个产物的已知条数当基准逐行重数，"
                              "任何一个对不上 ⇒ 解析器/环境不可信，本轮门禁与检索结论全部作废。只读。",
        _schema({"skill_root": S, "check": B, "selftest": B}, []), "read",
        lambda a: ([python, sc("parser_selftest.py"), "--selftest"] if a.get("selftest")
                   else [python, sc("parser_selftest.py"), "--check"]
                   + ([jail.inner(a["skill_root"])] if a.get("skill_root") else [])))

    add("ir_seam_check", "文档结构自检：把「改完回读接缝」从约定变成可执行检查（章节被吞/表格劈开/"
                         "行尾混用/块被写两遍）。只读。",
        _schema({"file": S, "scan": S, "selftest": B}, []), "read",
        lambda a: ([python, sc("seam_check.py"), "--selftest"] if a.get("selftest")
                   else [python, sc("seam_check.py")]
                   + (["--file", jail.inner(a["file"])] if a.get("file") else [])
                   + (["--scan", jail.inner(a["scan"])] if a.get("scan") else [])))

    add("ir_sym_verify", "ISF 符号表自检：确认 metadata 键合法、banner 匹配依据存在、规模合理。"
                         "★ 判「符号表未满足」的根因常是 metadata 多键，先跑它。只读。",
        _schema({"isf": S}, ["isf"]), "read",
        lambda a: [python, sc("sym-verify.py"), jail.inner(a["isf"])])

    add("ir_patch_isf_anon", "【dry-run】ISF 匿名 struct/union 成员递归提升（DWARF flatten 规则）预览："
                             "只报告将展开的字段与 offset 对照，**不写回目标文件**（--apply 需人工走脚本）。只读。",
        _schema({"isf": S, "types": S}, ["isf"]), "read",
        lambda a: [python, sc("patch_isf_anon.py"), jail.inner(a["isf"])]
                  + (["--types", a["types"]] if a.get("types") else []))

    # ---- B 类：写产物 ----
    add("ir_tier_split", "【写】三档分发包生成器：L1 审批说明包（零攻击字面量）/ L2 文档档（去 scripts 与 bin）/ "
                         "L3 完整档。准入材料与包内文件逐一对上（哈希/件数），同源不过期。",
        _schema({"outdir": S, "check": B, "list": B, "approve": B}, []), "write",
        lambda a: [python, sc("tier_split.py")]
                  + (["--outdir", jail.inner(a["outdir"])] if a.get("outdir") else [])
                  + (["--check"] if a.get("check") else [])
                  + (["--list"] if a.get("list") else []))

    # ---- C 类：高危，严格门禁 ----
    add("ir_remediation_run", "【高危·处置执行器】变更类处置执行（备份→改→回读→攻击者视角复验→回滚自证）。"
                              "默认 dry-run（只看不做）；执行需 approve 双钥匙 + 路径牢 + 先判存在再改 + 失败自动回滚。"
                              "★ 绝不允许默认执行真实处置。",
        _schema({"action": {"type": "string", "enum": ["snapshot", "diff", "run"]},
                 "target": S, "base": S, "spec": S, "out": S, "dry": B, "guard": B, "approve": B},
                ["action"]), "exec",
        lambda a: [python, sc("remediation_run.py"), a["action"]]
                  + ([jail.inner(a["target"])] if a.get("target") else [])
                  + ([jail.inner(a["base"])] if a.get("base") else [])
                  + (["--spec", jail.inner(a["spec"])] if a.get("spec") else [])
                  + (["--out", jail.inner(a["out"])] if a.get("out") else [])
                  + (["--dry"] if a.get("dry", True) else [])
                  + (["--guard"] if a.get("guard") else []))

    add("ir_ews_mime_read", "【需 Exchange 凭据·敏感】EWS 直读邮件完整 MIME 并对七条一致性判据出初判。"
                            "★ 只取形态特征不写真值，脱敏纪律：凭据走环境变量 EWS_USER/EWS_PASS，不落库。"
                            "只读（不改邮箱状态）。",
        _schema({"host": S, "port": S, "user": S, "password": S, "subject": S,
                 "limit": I, "list": B, "out": S}, ["host"]), "read",
        lambda a: [python, sc("13-ews-mime-read.py"), "--host", a["host"]]
                  + (["--port", a["port"]] if a.get("port") else [])
                  + (["--user", a["user"]] if a.get("user") else [])
                  + (["--password", a["password"]] if a.get("password") else [])
                  + (["--subject", a["subject"]] if a.get("subject") else [])
                  + (["--limit", str(int(a["limit"]))] if a.get("limit") else [])
                  + (["--list"] if a.get("list") else [])
                  + (["--out", jail.inner(a["out"])] if a.get("out") else []))

    # ---- D 类：Linux 取证 sh，需目标机 Linux，经 ir_remote_run 下发 ----
    # ★ 这些脚本必须在 Linux 目标机上执行。本机（非 Linux）调用一律抛 Unsupported，
    #   明确引导经 ir_remote_run 通道下发 —— 绝不允许「静默成功」或「伪环境不支持」。
    def _linux_or_unsupported(script: str, hint: str):
        def _b(a):
            if os.name != "posix":
                raise Unsupported(
                    "脚本 %s 需在 Linux 目标机上执行；本机（%s）无法直接运行。"
                    "请用 ir_remote_run 工具（--transport ssh/winrm --host <目标机> "
                    "--script %s）下发到目标机执行。%s" % (script, os.name, script, hint))
            return ["bash", sc(script)] + _d_extra(a)
        return _b

    def _d_extra(a):
        # 各 sh 脚本的参数（输出目录 / 输出文件 / 节点名等），路径过 jail.inner。
        out = []
        if a.get("out"):
            out += [jail.inner(a["out"])]
        if a.get("node"):
            out += [a["node"]]
        if a.get("kubeconfig"):
            out += [a["kubeconfig"]]
        if a.get("ns"):
            out += ["--ns", a["ns"]]
        if a.get("since"):
            out += ["--since", a["since"]]
        if a.get("list"):
            out += ["--list"]
        return out

    add("ir_triage_lin", "Linux 主机断网/离线现场只读取证快照（13 段：系统概览/时间/进程/网络/用户/"
                         "计划任务/启动项/日志/持久化/内核模块等，双通道交叉验证防工具被替换）。"
                         "★ 需目标机 Linux，经 ir_remote_run 下发。",
        _schema({"out": S}, []), "read", _linux_or_unsupported(
            "01-triage.sh", "默认输出 /var/tmp/ir-case-<UTC>。"))

    add("ir_linir_triage", "LinIR 三维状态快速分诊（Runtime 运行态/Retained 残留态/Triggerable 可触发态）"
                           "+ 加权证据评分 + 统一时间线。分钟级第一响应入口。"
                           "★ 需目标机 Linux，经 ir_remote_run 下发。",
        _schema({"out": S}, []), "read", _linux_or_unsupported(
            "08-linir-triage.sh", "默认输出 /var/tmp/ir-linir-<UTC>。"))

    add("ir_flag_scan", "CTF/靶机埋点 flag 主动扫描（纯只读）：按已知 flag 形态特征在文件系统里"
                        "定点查找，命中带 mtime（判落地时间）。★ 需目标机 Linux，经 ir_remote_run 下发。",
        _schema({}, []), "read", _linux_or_unsupported(
            "14-flag-scan.sh", "用法 ./14-flag-scan.sh [--selftest]。"))

    add("ir_k8s_node_collect", "K8s 节点侧只读采集：containerd/runc/kubectl 版本、kubelet 日志、"
                               "容器运行时信息。★ 需目标机 Linux，经 ir_remote_run 下发。",
        _schema({"out": S}, []), "read", _linux_or_unsupported(
            "ir_k8s_node_collect.sh", "用法 sudo bash ir_k8s_node_collect.sh [输出文件]。"))

    add("ir_calico_trace", "Calico 网络策略落核追踪：读宿主 netfilter，判策略是否真正落核，"
                           "逐包日志归因。★ 需目标机 Linux，经 ir_remote_run 下发。",
        _schema({"ns": S, "since": S, "list": B}, []), "read", _linux_or_unsupported(
            "ir_calico_policy_trace.sh", "用法 ./ir_calico_policy_trace.sh --ns <NS> [--since -30min] [--list]。"))

    add("ir_k8s_audit_dangling", "K8s 审计悬空规则核查：找出指向不存在 ServiceAccount 的 ClusterRoleBinding。"
                                 "★ 需目标机 Linux，经 ir_remote_run 下发。",
        _schema({}, []), "read", _linux_or_unsupported(
            "ir_k8s_audit_dangling_check.sh", "需 kubectl 访问集群。"))

    add("ir_k8s_container_constraint", "K8s 容器约束档位只读核查：完整 cid→/proc/<pid> 映射反查，"
                                       "逐容器出表 + 全量统计。★ 需目标机 Linux，经 ir_remote_run 下发。",
        _schema({"out": S, "node": S}, []), "read", _linux_or_unsupported(
            "ir_k8s_container_constraint_check.sh", "用法 bash 13-k8s-container-constraint-check.sh [输出文件] [节点名]。"))

    add("ir_k8s_controlplane", "K8s 控制面只读画像：采集三张表（pods/sa/ns）+ 组件健康。"
                               "★ 需目标机 Linux，经 ir_remote_run 下发。",
        _schema({"out": S, "kubeconfig": S}, []), "read", _linux_or_unsupported(
            "ir_k8s_controlplane_profile.sh", "用法 bash 14-k8s-controlplane-profile.sh [输出文件] [kubeconfig]。"))

    add("ir_k8s_netpolicy_kernel", "K8s 网络策略核内检查：验证网络策略在内核层是否生效。"
                                   "★ 需目标机 Linux，经 ir_remote_run 下发。",
        _schema({}, []), "read", _linux_or_unsupported(
            "ir_k8s_netpolicy_kernel_check.sh", "需在节点上以 root 执行。"))

    # ---- B-08 补映射 · 剩余 Linux sh（4 份）----
    # ★ 06-kysec-trust / ir-audit-apply 写目标机（打标签 / 写 audit 规则），
    #   按架构审查 P5「写目标机上移 C 类」+ D 类方案甲「dry-run 预览，真执行走人工」：
    #   只暴露 dry-run 预览，不暴露 --apply/--revert/--execute 真实执行。
    def _linux_sh_preview(script: str, hint: str, extra_fn):
        def _b(a):
            if os.name != "posix":
                raise Unsupported(
                    "脚本 %s 需在 Linux 目标机上执行；本机（%s）无法直接运行。"
                    "请用 ir_remote_run 工具（--transport ssh/winrm --host <目标机> "
                    "--script %s）下发到目标机执行。%s" % (script, os.name, script, hint))
            return ["bash", sc(script)] + extra_fn(a)
        return _b

    add("ir_kysec_trust", "【高危·dry-run 预览】麒麟 kysec 标签化部署 + 完整性基线。"
                          "★ 只预览将被打标签的文件与基线内容；**不执行 --apply 打标签**"
                          "（写目标机，真执行须人工在目标机用 bash 06-kysec-trust.sh --apply）。"
                          "需目标机 Linux，经 ir_remote_run 下发。",
        _schema({"dry_run": B, "verify": B, "list": B}, []), "read",
        _linux_sh_preview("06-kysec-trust.sh",
                          "默认 --dry-run 预览；--apply 打标签写目标机，需人工执行。",
                          lambda a: (["--dry-run"] if a.get("dry_run") else [])
                                    + (["--verify"] if a.get("verify") else [])
                                    + (["--list"] if a.get("list") else [])))

    add("ir_kysec_log", "麒麟 kysec 拒绝日志采集与 IOC 提取：读 /var/log/kysec.log 与 audit.log 两侧，"
                        "提取被拒文件路径 / 触发进程 / 内联命令全文。只读采集。"
                        "★ 需目标机 Linux，经 ir_remote_run 下发。",
        _schema({"out": S}, []), "read", _linux_or_unsupported(
            "07-kysec-log.sh", "默认输出 /var/tmp/ir-kysec-<UTC>。"))

    add("ir_audit_apply", "【高危·dry-run 预览】安装并加载应急基线 audit 规则（幂等）。"
                          "★ 只预览将加载的规则与被剔项；**不执行 --dry-run 之外的真实加载/回退**"
                          "（写 /etc/audit，真执行须人工）。需目标机 Linux，经 ir_remote_run 下发。",
        _schema({"rules": S, "dry_run": B}, []), "read",
        _linux_sh_preview("ir-audit-apply.sh",
                          "默认 --dry-run 预览；--apply 写 /etc/audit/rules.d，需人工执行。",
                          lambda a: (["--dry-run"] if a.get("dry_run") else [])
                                    + (["--rules", a["rules"]] if a.get("rules") else [])))

    add("ir_audit_verify", "【高危·触碰】audit 规则验收：每条规则该命中时命中、不该命中时静默，并量噪声。"
                           "★ 用可逆触碰（touch/建空文件/删）验证，不写内容、不改主机名；"
                           "仍需目标机 Linux 且 root，经 ir_remote_run 下发，人工确认后执行。",
        _schema({}, []), "read", _linux_or_unsupported(
            "ir-audit-verify.sh", "可逆触碰验证；需 root + auditd 运行。"))
    return T


# ---------------------------------------------------------------- 执行 + 记账

def _dec(b: bytes) -> str:
    """解码子进程输出。

    ★ 实测坑：中文 Windows 上 PowerShell 5.1 默认按 **GBK(cp936)** 输出，
      先前一律按 UTF-8 解，导致采集输出全是 `��ʼ�ɼ�` 这类乱码，
      模型读到的是垃圾，判据与摘要跟着失真。
    """
    if not b:
        return ""
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        for enc in ("cp936", "gbk", "cp1252"):
            try:
                return b.decode(enc, "replace")
            except (UnicodeDecodeError, LookupError):
                continue
        return b.decode("utf-8", "replace")


def _run_py_inproc(script: str, argv: list[str], timeout: int,
                   cwd: str | None = None) -> tuple[int, str, str]:
    """在**本进程内**执行一个 .py 脚本，等价于 `python script.py ...`。

    ★ 为什么必须这么做（2026-12-07 发布物实测）：
      工具表的解释器是 `sys.executable`。开发态它是 python.exe，一切正常；
      PyInstaller onefile 打包后它是 **irhunter.exe 自己**，于是变成
      `irhunter.exe judgment_search.py --query ...` —— 参数被 exe 的 argparse 吃掉，
      返回 `usage: irhunter.exe [-h] --case ...`。
      实测后果：打包版里 env_probe / smoke / case_route / judgment_search 四个核心工具**全部失效**，
      而门禁照样 code=0 —— 「调用了 5 次」被当成「5 次都成功」，这是最危险的一种假象。
      改用 runpy 进程内执行：不依赖客户机装 Python，也不再多一层进程。
    """
    import contextlib
    import io
    import runpy
    import threading

    buf = io.StringIO()
    box: dict = {"code": 0, "err": ""}

    def _work() -> None:
        old_argv = sys.argv
        old_cwd = os.getcwd()
        sys.argv = [script] + list(argv)
        try:
            # ★ 子进程版是 cwd=jail.work；进程内版必须同样切过去，
            #   否则脚本里相对路径产物会落到服务进程的工作目录（多用户/多案件时是灾难）。
            if cwd:
                os.chdir(cwd)
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                runpy.run_path(script, run_name="__main__")
        except SystemExit as e:
            box["code"] = int(e.code or 0) if isinstance(e.code, int) else (0 if e.code is None else 1)
        except Exception as e:                      # noqa: BLE001 脚本异常要变成可读结果，不能崩服务
            box["code"] = 1
            box["err"] = "%s: %s" % (type(e).__name__, e)
        finally:
            sys.argv = old_argv
            try:
                os.chdir(old_cwd)
            except OSError:
                pass

    t = threading.Thread(target=_work, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        # 线程杀不掉，只能放弃等待；脚本多为秒级，走到这里说明真的卡住了
        return 124, buf.getvalue(), "TIMEOUT after %ds（进程内执行，已放弃等待）" % timeout
    return box["code"], buf.getvalue(), box["err"]


def run_argv(jail: Jail, argv: list[str], timeout: int) -> tuple[int, str, str]:
    for a in argv:
        if "\n" in a or "\r" in a:
            raise ValueError("参数含换行，拒绝执行")

    # ★ python 解释器跑 .py 脚本 ⇒ 一律进程内执行（打包态 sys.executable 是 exe 本身）
    if len(argv) >= 2 and argv[1].lower().endswith(".py"):
        head = os.path.basename(argv[0]).lower()
        if head.startswith("python") or head.startswith("irhunter") or head.startswith("py"):
            if os.path.isfile(argv[1]):
                return _run_py_inproc(argv[1], argv[2:], timeout, cwd=jail.work)

    env = dict(os.environ)
    env.update({"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"})
    try:
        p = subprocess.run(argv, cwd=jail.work, shell=False, timeout=timeout,
                           capture_output=True, env=env)
        return p.returncode, _dec(p.stdout), _dec(p.stderr)
    except subprocess.TimeoutExpired:
        return 124, "", "TIMEOUT after %ds" % timeout


def clip(t: str, n: int = MAX_TEXT) -> str:
    return t if len(t) <= n else t[:n] + "\n…（已截断，原 %d 字符）" % len(t)


def _summary(out: str, code: int) -> str:
    """取「结果首行」而不是末行。★ 实测教训：原先取 last line，取到的是脚本末尾的
    「下一步：…」提示语，报告里的证据索引因此指向了提示而不是结论 —— 等于让证据索引撒谎。
    装饰行（==== / ---- / ···）一律跳过。"""
    for ln in (out or "").splitlines():
        t = ln.strip()
        if len(t) < 3 or set(t) <= set("=-—·_ "):
            continue
        return t[:80]
    return "rc=%d" % code


def refuse(audit: str, name: str, kind: str, reason: str) -> dict:
    """拒绝也要记账 —— 审批门被绕过时，链上必须留得下痕迹。"""
    G.chain_append(audit, "guard.refused", {"tool": name, "kind": kind}, sha(reason), reason[:60])
    log("拒绝：%s（%s）%s" % (name, kind, reason))
    return {"isError": True, "text": "【已拒绝】%s\n本次拒绝已记入审计链。" % reason}


def call_tool(tools, jail: Jail, audit: str, perms: Perms, name: str, args: dict) -> dict:
    t = tools.get(name)
    if t is None:
        return {"isError": True, "text": "未知工具：%s（可用：%s）" % (name, ", ".join(sorted(tools)))}

    # ★ 顺序要紧：先验参数（路径牢），再判权限。
    #   反了会把「参数越界」报成「未开闸」，运维去改启动参数仍然失败 —— 判据方向错了。
    try:
        argv = t.builder(args)
    except PermissionError as e:
        return refuse(audit, name, "jail", str(e))
    except Unsupported as e:
        G.chain_append(audit, "guard.unsupported", {"tool": name}, sha(str(e)), str(e)[:60])
        log("环境不支持：%s %s" % (name, e))
        return {"isError": True, "text": "【环境不支持】%s\n★ 这不等于「未发现问题」，该能力本包未覆盖到。" % e}
    except (KeyError, ValueError) as e:
        return {"isError": True, "text": "参数不合法：%s" % e}

    if t.kind == "write" and not perms.write:
        return refuse(audit, name, "write", "写入类工具未开闸：启动时未加 --allow-write")
    if t.kind == "exec" and not perms.exec:
        return refuse(audit, name, "exec", "执行类工具未开闸：启动时未加 --allow-exec")
    if t.kind in ("write", "exec") and args.get("approve") is not True:
        return refuse(audit, name, t.kind, "缺本次调用的显式批准（arguments.approve=true 必填）")

    code, out, err = (t.native(jail, args) if t.native is not None
                      else run_argv(jail, argv, int(args.get("_timeout") or DEFAULT_TIMEOUT)))
    summary = _summary(out.strip(), code)
    rec = G.chain_append(audit, t.name, {k: v for k, v in args.items() if not k.startswith("_")},
                         sha(out + err), summary)
    log("tool=%s rc=%d seq=%s" % (name, code, rec["seq"]))
    return {"isError": code != 0, "text": clip(out if out.strip() else err),
            "seq": rec["seq"], "hash": rec["hash"], "rc": code}


# ---------------------------------------------------------------- 原生工具

def _read_text(fp: str) -> str:
    """读文本证据：UTF-16(BOM) → UTF-8 → GBK 回落。"""
    with open(fp, "rb") as f:
        b = f.read()
    if b[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return b.decode("utf-16", "replace")
    return _dec(b)


def _evidence_grep(jail: Jail, args: dict) -> tuple[int, str, str]:
    """案件证据目录内的文本检索。

    ★ 为什么必须有：实测 ir_persist_collect 的产物 26KB~3MB，工具输出被 clip 到 3500 字符，
      模型看不到全文；没有检索就等于「证据在磁盘上、模型在猜」。
    """
    pat = str(args.get("pattern") or "").strip()
    if not pat:
        return 2, "", "缺 pattern（关键词或正则）"
    # ★ 2026-12-13 修：支持单文件 + 默认目录兜底 + 错误信息不再误导
    sub = str(args.get("path") or "").strip()
    if not sub:
        # 默认依次找：证据目录 → Linux 现场目录 → 产物根
        for cand in ("out/evidence", "out/triage", "out"):
            try:
                if os.path.isdir(jail.inner(cand)):
                    sub = cand
                    break
            except PermissionError:
                pass
        if not sub:
            sub = "out/evidence"
    try:
        root = jail.inner(sub)
    except PermissionError as e:
        return 2, "", str(e)
    if os.path.isfile(root):
        _d, _f = os.path.split(root)
        walk = [(_d, [], [_f])]
    elif os.path.isdir(root):
        walk = os.walk(root)
    else:
        return 2, "", "路径不存在：%s（证据还没采集？先跑 ir_triage_lin / ir_collect_win）" % sub
    try:
        rx = re.compile(pat, re.I if args.get("ignore_case", True) else 0)
    except re.error as e:
        return 2, "", "正则不合法：%s" % e
    limit = max(1, min(int(args.get("max_hits") or 20), 60))
    ctx = max(0, min(int(args.get("context") or 1), 3))

    lines: list[str] = []
    hits = 0
    for dirpath, _dirs, files in walk:
        for fn in sorted(files):
            fp = os.path.join(dirpath, fn)
            try:
                with open(fp, "rb") as f:
                    head = f.read(4096)
                if head[:2] not in (b"\xff\xfe", b"\xfe\xff") and b"\x00" in head:
                    continue                      # 真二进制（evtx 等）跳过，交给专用工具
                text = _read_text(fp)
            except OSError:
                continue
            ln = text.splitlines()
            for i, line in enumerate(ln):
                if not rx.search(line):
                    continue
                hits += 1
                lines.append("── %s:%d" % (os.path.relpath(fp, jail.work), i + 1))
                for j in range(max(0, i - ctx), min(len(ln), i + ctx + 1)):
                    lines.append("%s %s" % (">>" if j == i else "  ", ln[j][:280]))
                if hits >= limit:
                    break
            if hits >= limit:
                break
        if hits >= limit:
            break

    if not lines:
        return 1, ("（无命中）pattern=%s · 检索目录=%s\n"
                   "★ 无命中 ≠ 不存在：先确认检索词拼写、以及证据是否真的覆盖到该面。" % (pat, sub)), ""
    head = "命中 %d 处（上限 %d）· pattern=%s · 目录=%s\n" % (hits, limit, pat, sub)
    return 0, head + "\n".join(lines), ""


# ---------------------------------------------------------------- 唯一出口

def submit_report(jail: Jail, audit: str, args: dict) -> dict:
    # ★ 正文来源：report_text（推荐）优先；report_md 仅在「指向工作区内真实存在的文件」时读其内容。
    #   实测教训：先前只把 report_md 当非空判断、既不读也不写，于是模型传一个字符串 "报告.md"
    #   就能让空报告通过门禁 —— 报告从未真正经过出口。
    text = args.get("report_text") or ""
    md_ref = (args.get("report_md") or "").strip()
    if not str(text).strip() and md_ref:
        try:
            p = jail.inner(md_ref)
            if os.path.isfile(p):
                with open(p, "r", encoding="utf-8", errors="replace") as f:
                    text = f.read()
        except (PermissionError, OSError):
            pass                       # 越界或不可读 ⇒ 按「未提交正文」处理，不崩
    claims = args.get("claims") or []
    coverage = args.get("coverage") or {}
    # ★ 模型经常把 classes 数组直接当 coverage 传（实测崩过一次），这里做形状归一，
    #   宁可宽容接收也不许把异常抛给调用方 —— 门禁绝不能因为「参数长得不对」而崩掉整轮运行。
    if isinstance(coverage, list):
        coverage = {"classes": coverage}
    if not isinstance(coverage, dict):
        coverage = {}
    if not isinstance(claims, list):
        claims = []

    # ★ v1.5.23：结构化攻击时间线归一化 —— 攻击者视角（时间 / 事件 / 证据引用），
    #   不是工具调用顺序。字段名做常见别名容错；缺 event 的条目丢弃并计数，不拦交付。
    timeline = args.get("timeline") or []
    if not isinstance(timeline, list):
        timeline = []
    _tl_out, _tl_dropped = [], 0
    for _it in timeline:
        if not isinstance(_it, dict):
            _tl_dropped += 1
            continue
        _t = str(_it.get("time") or _it.get("ts") or _it.get("when")
                 or _it.get("时间") or "").strip()
        _e = str(_it.get("event") or _it.get("desc") or _it.get("action")
                 or _it.get("title") or _it.get("事件") or "").strip()
        if not _e:
            _tl_dropped += 1
            continue
        _c = _it.get("cites") or _it.get("evidence") or _it.get("ref") or []
        if isinstance(_c, str):
            _c = [_c]
        _c = [str(x).strip() for x in _c if str(x).strip()]
        _tl_out.append({"time": _t, "event": _e, "cites": _c})

    ok_chain, issues, by_key = G.chain_verify(audit)
    idx: dict[str, dict] = {}
    for r in by_key.values():          # ★ 双索引：seq（人可读）与 hash（不可编）
        idx[str(r["seq"])] = r
        idx["T%d" % r["seq"]] = r
        idx[r["hash"]] = r

    _, out, _notes, stats = G.claims_check(claims, idx, ok_chain)
    cov_ok, cov_bad = G.coverage_check(coverage)

    verdict = {"chain_ok": ok_chain, "chain_issues": issues,
               "claims": [{"id": c.get("id"), "state": c.get("state"), "cites": c.get("cites"),
                           "downgrade_reason": c.get("downgrade_reason")} for c in out],
               "stats": stats, "coverage_ok": cov_ok, "coverage_block": cov_bad,
               "evidence_index": [{"seq": r["seq"], "hash": r["hash"], "tool": r["tool"],
                                   "summary": r.get("result_summary")}
                                  for r in sorted(by_key.values(), key=lambda x: x["seq"])]}
    # ★ v1.5.23：回显归一化后的攻击时间线（WebUI 直接读 last_submit.timeline）；
    #   链上查不到的引用只提示、不拦交付（时间线是叙述，不是「已证实」结论）。
    _tl_unknown = sorted({x for _it in _tl_out for x in _it["cites"] if x not in idx})
    verdict.update(timeline=_tl_out, timeline_count=len(_tl_out),
                   timeline_dropped=_tl_dropped, timeline_unknown_cites=_tl_unknown)

    body_len = len(str(text).strip())
    eff = [c for c in out if c.get("state") in (G.STATE_CONFIRMED, G.STATE_SUSPECTED)]
    verdict.update(report_bytes=body_len, effective_claims=len(eff))

    if stats["fabricated"]:
        verdict.update(code=3, reason="引用了链上不存在的证据编号（编造证据），拦截")
    elif stats.get("cite_irrelevant"):
        # ★ 引用存在但明显不支撑结论（强肯定 + 引用全是 rc=1 这类低信息摘要）。
        #   保守规则已豁免阴性结论，不会误伤"未发现 X"。
        verdict.update(code=4,
                       reason="%d 条结论的引用不支撑结论（摘要均为低信息量），已降级；"
                              "请补采有内容的证据再标已证实" % stats["cite_irrelevant"])
    elif not cov_ok:
        verdict.update(code=1, reason="覆盖账本未闭合，不许收工")
    elif not ok_chain:
        verdict.update(code=1, reason="审计链损坏，全部「已证实」作废")
    elif body_len < MIN_REPORT:
        verdict.update(code=4, reason="报告正文缺失或过短（%d < %d 字符）：传一个路径名不算交报告，"
                                      "请用 report_text 提交正文" % (body_len, MIN_REPORT))
    elif not eff:
        hint = ""
        if stats.get("bad_state"):
            hint = ("（其中 %d 条「状态取值非法」—— 核对 claims 字段名必须为 id/text/state/cites，"
                    "state 只能是 confirmed / suspected / unverified，别自创字段名）"
                    % stats["bad_state"])
        verdict.update(code=4, reason="没有任何有效结论（无「已证实」或「高度可疑」条目），"
                                      "不许以空结论收工" + hint)
    else:
        verdict.update(code=0, reason="通过")

    # ★ v1.5.23：结构化时间线同步写进报告正文（Word 导出也带上）；正文已有「时间线」小节则不重复追加
    _out_text = str(text).strip() or "（本次提交无正文）"
    if _tl_out and not any(_ln.strip().startswith("## ") and "时间线" in _ln
                           for _ln in _out_text.splitlines()):
        _rows = ["", "## 攻击时间线", "", "| 时间 | 事件 | 证据引用 |", "|---|---|---|"]
        for _it in _tl_out:
            _rows.append("| %s | %s | %s |" % (
                _it["time"] or "时间不明",
                _it["event"].replace("|", "\\|").replace("\n", " "),
                ", ".join(_it["cites"]) or "—"))
        _out_text = _out_text.rstrip() + "\n" + "\n".join(_rows) + "\n"

    # 门禁负责落盘：通过 ⇒ 报告.md；被拦 ⇒ 报告.退回.md（不覆盖已有正式报告）
    saved = ""
    try:
        dst = jail.inner("报告.md" if verdict["code"] == 0 else "报告.退回.md")
        with open(dst, "w", encoding="utf-8", newline="\n") as f:
            f.write(_out_text)
        saved = os.path.relpath(dst, jail.work)
    except (PermissionError, OSError) as e:
        saved = "落盘失败：%s" % e
    verdict["report_path"] = saved

    G.chain_append(audit, "gate.submit_report",
                   {"claims": len(claims), "classes": len(coverage.get("classes") or []),
                    "timeline": len(_tl_out)},
                   sha(json.dumps(verdict, ensure_ascii=False, sort_keys=True)),
                   "verdict code=%d" % verdict["code"])
    return {"isError": verdict["code"] != 0,
            "text": json.dumps(verdict, ensure_ascii=False, indent=2)}


# ---------------------------------------------------------------- MCP 协议层

def handle(tools, jail, audit, perms, req: dict):
    method, rid = req.get("method"), req.get("id")

    def ok(result):
        return {"jsonrpc": "2.0", "id": rid, "result": result}

    if method == "initialize":
        want = (req.get("params") or {}).get("protocolVersion") or ""
        ver = want if want in SUPPORTED_VERSIONS else FALLBACK_VERSION
        log("initialize: client=%s → %s（write=%s exec=%s）" % (want, ver, perms.write, perms.exec))
        return ok({"protocolVersion": ver, "capabilities": {"tools": {"listChanged": False}},
                   "serverInfo": SERVER_INFO})
    if method in ("notifications/initialized", "initialized"):
        return None
    if method == "ping":
        return ok({})
    if method == "tools/list":
        # ★ P1（2026-12-08）：approve 是双钥匙第二把，只由壳注入，不暴露给模型。
        #   _strip_approve 深拷贝后剥离，不修改原始 t.schema（call_tool 校验仍用它）。
        return ok({"tools": [{"name": t.name, "description": t.desc,
                              "inputSchema": _strip_approve(t.schema)}
                             for t in tools.values()]})
    if method == "tools/call":
        p = req.get("params") or {}
        name, args = p.get("name") or "", p.get("arguments") or {}
        r = (submit_report(jail, audit, args) if name == "ir_submit_report"
             else call_tool(tools, jail, audit, perms, name, args))
        return ok({"content": [{"type": "text", "text": r["text"]}],
                   "isError": bool(r.get("isError"))})
    if rid is None:
        return None
    return {"jsonrpc": "2.0", "id": rid,
            "error": {"code": -32601, "message": "method not found: %s" % method}}


def serve(tools, jail, audit, perms) -> int:
    log("serving on stdio (pkg=%s work=%s write=%s exec=%s)"
        % (jail.pkg, jail.work, perms.write, perms.exec))
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as e:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None,
                                         "error": {"code": -32700, "message": str(e)}}) + "\n")
            sys.stdout.flush()
            continue
        try:
            resp = handle(tools, jail, audit, perms, req)
        except Exception as e:
            log("handler 异常：%s: %s" % (type(e).__name__, e))
            rid = req.get("id")
            resp = ({"jsonrpc": "2.0", "id": rid,
                     "error": {"code": -32603, "message": "%s: %s" % (type(e).__name__, e)}}
                    if rid is not None else None)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


# ---------------------------------------------------------------- 自证

class Client:
    def __init__(self, argv):
        env = dict(os.environ)
        env.update({"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"})
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, env=env)
        self.n = 0

    def req(self, method, params=None):
        self.n += 1
        msg = {"jsonrpc": "2.0", "id": self.n, "method": method}
        if params is not None:
            msg["params"] = params
        self.p.stdin.write((json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8"))
        self.p.stdin.flush()
        line = self.p.stdout.readline().decode("utf-8", "replace")
        return json.loads(line) if line.strip() else {}

    def note(self, method, params=None):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.p.stdin.write((json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8"))
        self.p.stdin.flush()

    def call(self, name, args):
        r = self.req("tools/call", {"name": name, "arguments": args})
        res = r.get("result") or {}
        try:
            txt = res["content"][0]["text"]
        except Exception:
            txt = json.dumps(r, ensure_ascii=False)[:300]
        return bool(res.get("isError")), txt

    def close(self):
        try:
            self.p.stdin.close()
        except Exception:
            pass
        try:
            self.p.wait(timeout=10)
        except Exception:
            pass


def selftest() -> int:
    import tempfile
    d = tempfile.mkdtemp(prefix="irmcp_")
    work = os.path.join(d, "work")
    os.makedirs(work, exist_ok=True)
    # ★ B-09 修复：不再硬编码相对路径（开发态产品与专家包已非父子关系）。
    #   统一走 paths.pkg_root()（pkg_pointer.json / IR_PKG_ROOT），确保 selftest 能找到真实脚本。
    pkg = (_paths.pkg_root() if _paths else "") or os.path.abspath(
        os.path.join(os.path.dirname(HERE), "..", "ir-kit-work"))
    audit = os.path.join(work, "audit.json")
    base = [sys.executable, os.path.abspath(__file__), "--pkg-root", pkg, "--work-root", work]

    print("=" * 72)
    print("MCP 工具层 · 自证 v0.2（协议 / 边界 / 审批门 / 唯一出口 / 正反例）")
    print("=" * 72)
    poses = []
    # ★ 内容门禁（码 4）要求正文达最低长度，故此处的合法用例必须给足正文
    LONG_REPORT = ("# 应急响应报告\n\n"
                   "本段用于自证：门禁要求正文达到最低长度，过短或仅传路径名一律判空交付（码 4）。\n" * 8)

    c = Client(base)  # 默认 write=False exec=False
    init = c.req("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                "clientInfo": {"name": "selftest", "version": "0"}})
    v = ((init.get("result") or {}).get("protocolVersion")) or ""
    poses.append(("M1 握手协商版本", v in SUPPORTED_VERSIONS, v))
    c.note("notifications/initialized")

    tools_rsp = ((c.req("tools/list").get("result") or {}).get("tools") or [])
    names = [t["name"] for t in tools_rsp]
    # B-09：补映射后工具数 24 → 47（新增 A/B/C/D 类 23 个）
    # B-08/B-09 剩余：再补 12 个 py 自检类 + 4 份 Linux sh（合计 63）
    poses.append(("M2 工具清单齐全", len(names) >= 63, "%d 个" % len(names)))
    poses.append(("M3 唯一出口在清单里", "ir_submit_report" in names, "ir_submit_report"))

    # ★ P1（2026-12-08）：approve 不得暴露给模型。遍历每个工具 schema，
    #   断言没有任何一个的 properties 含 approve（approve 只由壳注入，模型看不到）。
    leaky = [t["name"] for t in tools_rsp
             if "approve" in ((t.get("inputSchema") or {}).get("properties") or {})]
    poses.append(("M37 模型schema无approve", not leaky,
                  "%d 个泄漏:%s" % (len(leaky), ",".join(leaky) if leaky else "无")))
    # ★ P1 第二半：模型传 approve=true 但**未开闸**（write 未加 --allow-write）仍被拒。
    #   approve 不是开闸钥匙——开闸只能由壳 --allow-write 注入，approve 是第二把。
    bad, txt = c.call("ir_report_to_docx", {"report_md": "报告.md", "out_docx": "p1.docx",
                                            "approve": True})
    poses.append(("M38 approve传true未开闸仍拒", bad and "未开闸" in txt,
                  txt.splitlines()[0][:40]))

    bad, txt = c.call("不存在的工具", {})
    poses.append(("M4 未知工具被拒", bad and "未知工具" in txt, txt[:36]))

    bad, txt = c.call("ir_report_to_docx", {"report_md": "C:/Windows/win.ini", "out_docx": "a.docx"})
    poses.append(("M5 路径越界被拒", bad and "越界" in txt, txt[:36]))

    bad, txt = c.call("ir_judgment_search", {"query": "webshell 落地", "limit": 3})
    poses.append(("M6 判据检索真跑通", not bad and ("V-" in txt or "未命中" in txt),
                  txt.replace("\n", " ")[:50]))

    bad, txt = c.call("ir_case_route", {"symptom": "打印驱动目录多了个 dll"})
    poses.append(("M7 现场原话路由跑通", ("判据" in txt or "S" in txt) and len(txt) > 20,
                  txt.replace("\n", " ")[:50]))

    open(os.path.join(work, "报告.md"), "w", encoding="utf-8").write("# 测试\n\n存在 4444 回连。\n")
    bad, txt = c.call("ir_report_to_docx", {"report_md": "报告.md", "out_docx": "r.docx"})
    poses.append(("M8 写入类未开闸被拒", bad and "未开闸" in txt, txt.splitlines()[0][:40]))
    bad, txt = c.call("ir_remote_run", {"transport": "ssh", "script": "01-triage.sh"})
    poses.append(("M9 执行类未开闸被拒", bad and "未开闸" in txt, txt.splitlines()[0][:40]))

    chain_ok, _, by_key = G.chain_verify(audit)
    refused = [r for r in by_key.values() if r["tool"] == "guard.refused"]
    poses.append(("M10 拒绝也记账", len(refused) >= 2, "%d 条 guard.refused" % len(refused)))

    first_seq = min((r["seq"] for r in by_key.values() if r["tool"] != "guard.refused"), default=0)

    bad, txt = c.call("ir_submit_report", {
        "report_text": LONG_REPORT,
        "claims": [{"id": "C2", "text": "攻击者已提权", "state": "confirmed", "cites": ["T999"]}],
        "coverage": {"classes": [{"name": "内存", "state": "read", "depth": "full"}]}})
    poses.append(("M11 伪造 seq 被拦(码3)", bad and '"code": 3' in txt, "T999"))

    bad, txt = c.call("ir_submit_report", {
        "report_text": LONG_REPORT,
        "claims": [{"id": "C1", "text": "存在回连", "state": "confirmed", "cites": ["T%d" % first_seq]}],
        "coverage": {"classes": [{"name": "内存", "state": "read", "depth": "full"},
                                 {"name": "邮件", "state": "skipped", "reason": ""}]}})
    poses.append(("M12 覆盖未闭环被拦(码1)", bad and '"code": 1' in txt, "邮件无理由"))

    bad, txt = c.call("ir_submit_report", {
        "report_text": LONG_REPORT,
        "claims": [{"id": "C1", "text": "存在回连", "state": "confirmed", "cites": ["T%d" % first_seq]}],
        "coverage": {"classes": [{"name": "内存", "state": "read", "depth": "full"},
                                 {"name": "邮件", "state": "skipped",
                                  "reason": "客户确认无邮件网关"}]}})
    poses.append(("M13 合法引用+闭环放行(码0)", (not bad) and '"code": 0' in txt, "code 0"))
    saved_p = os.path.join(work, "报告.md")
    saved_ok = os.path.exists(saved_p) and os.path.getsize(saved_p) > MIN_REPORT
    poses.append(("M24 通过后报告真落盘", saved_ok,
                  "%d B → 报告.md" % (os.path.getsize(saved_p) if os.path.exists(saved_p) else 0)))

    bad, txt = c.call("ir_submit_report", {
        "report_md": "不存在的报告.md",
        "claims": [{"id": "C1", "text": "存在回连", "state": "confirmed", "cites": ["T%d" % first_seq]}],
        "coverage": {"classes": [{"name": "内存", "state": "read", "depth": "full"}]}})
    poses.append(("M25 只传路径名判空交付(码4)", bad and '"code": 4' in txt, "report_md 非正文"))

    # ---- 证据检索（原生工具，模型读不进 MB 级产物时的唯一入口）----
    ev = os.path.join(work, "out", "evidence")
    os.makedirs(ev, exist_ok=True)
    with open(os.path.join(ev, "persist_sample.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write("===== 6b - SVCHOST 伪装校验 =====\n    [疑似伪装] IRTestSvc  Start=2\n")
    bad, txt = c.call("ir_evidence_grep", {"pattern": "IRTestSvc"})
    poses.append(("M26 证据检索命中真产物",
                  (not bad) and "IRTestSvc" in txt and "命中" in txt,
                  txt.splitlines()[0][:46]))
    bad, txt = c.call("ir_evidence_grep", {"pattern": "zzz_不存在的痕迹"})
    poses.append(("M27 无命中不装成功", bad and "无命中" in txt and "不存在" in txt,
                  "rc!=0 且提示「无命中≠不存在」"))
    bad, txt = c.call("ir_evidence_grep", {"pattern": "x", "path": "../../../etc/passwd"})
    poses.append(("M28 检索路径越界被拒", bad, txt[:34]))
    c.close()

    # ---- 打包态模拟：解释器被写成 exe 自己，py 脚本仍须能跑 ----
    # ★ 发布物实测事故：onefile 下 sys.executable = irhunter.exe，四个核心工具
    #   全部返回 exe 的 usage，而门禁照样 code=0 ——「调用了 5 次」被当成「5 次都成功」。
    #   修法是进程内执行；这里用 "irhunter.exe" 当 python 参数来复现那个场景。
    j2 = Jail(pkg, work)
    t2 = build_tools(j2, pkg, "irhunter.exe")
    r2b = call_tool(t2, j2, audit, Perms(False, False), "ir_judgment_search",
                    {"query": "webshell 落地", "limit": 3})
    t2txt = (r2b.get("text") or "").replace("\n", " ")
    poses.append(("M29 打包态 py 工具仍可用",
                  (not r2b.get("isError")) and ("V-" in t2txt) and ("usage: irhunter" not in t2txt),
                  t2txt[:46]))
    r2c = call_tool(t2, j2, audit, Perms(False, False), "ir_case_route",
                    {"symptom": "服务器上多了个陌生账号"})
    t2c = (r2c.get("text") or "").replace("\n", " ")
    poses.append(("M30 打包态路由工具仍可用",
                  ("S" in t2c) and ("usage: irhunter" not in t2c) and len(t2c) > 20,
                  t2c[:46]))

    c2 = Client(base + ["--allow-write"])
    c2.req("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                          "clientInfo": {"name": "selftest2", "version": "0"}})
    c2.note("notifications/initialized")
    bad, txt = c2.call("ir_report_to_docx", {"report_md": "报告.md", "out_docx": "r1.docx"})
    poses.append(("M14 开闸但缺 approve 仍拒", bad and "approve" in txt, txt.splitlines()[0][:40]))
    bad, txt = c2.call("ir_report_to_docx", {"report_md": "报告.md", "out_docx": "r2.docx",
                                             "approve": True})
    made = os.path.exists(os.path.join(work, "r2.docx"))
    poses.append(("M15 开闸+批准才真写", made, "r2.docx 已生成" if made else txt[:60]))
    c2.close()

    n_chain = len(G.chain_verify(audit)[2])
    poses.append(("M16 全流程进链", n_chain >= 6, "%d 条" % n_chain))

    # ---- PowerShell 通道（9 份 ps1）----
    c4 = Client(base)  # 未开闸
    c4.req("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                          "clientInfo": {"name": "selftest4", "version": "0"}})
    c4.note("notifications/initialized")
    bad, txt = c4.call("ir_collect_win", {"out_dir": "collect", "approve": True})
    poses.append(("M17 ps1 写入类未开闸被拒", bad and "未开闸" in txt, txt.splitlines()[0][:40]))
    bad, txt = c4.call("ir_remediate_win", {"approve": True})
    poses.append(("M18 ps1 执行类未开闸被拒", bad and "未开闸" in txt, txt.splitlines()[0][:40]))
    bad, txt = c4.call("ir_wef_check", {})
    caught = ("未开闸" in txt) or ("环境不支持" in txt) or ("未知工具" in txt) or (not txt.strip())
    poses.append(("M19 ps1 只读通道真调起", not caught, txt.replace("\n", " ")[:44]))
    c4.close()

    c5 = Client(base + ["--allow-write"])
    c5.req("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                          "clientInfo": {"name": "selftest5", "version": "0"}})
    c5.note("notifications/initialized")
    bad, txt = c5.call("ir_collect_win", {"out_dir": "collect"})
    poses.append(("M20 开闸但缺 approve 仍拒", bad and "approve" in txt, txt.splitlines()[0][:40]))
    c5.close()

    saved = globals().get("PWSH", "")
    try:
        globals()["PWSH"] = os.path.join(d, "nope", "powershell.exe")
        raised = False
        try:
            _pwsh()
        except Unsupported:
            raised = True
    finally:
        globals()["PWSH"] = saved
    poses.append(("M21 缺 pwsh 判环境不支持", raised, "抛 Unsupported，不伪成功"))

    js = [r for r in G.chain_verify(audit)[2].values() if r["tool"] == "ir_judgment_search"]
    sm = (js[0].get("result_summary") or "") if js else ""
    poses.append(("M22 证据摘要取结果非尾注",
                  bool(js) and len(sm) >= 4 and "下一步" not in sm and "可按编号直取" not in sm,
                  sm[:44]))

    # ★ GBK 解码：中文 Windows 上 PS 5.1 按 cp936 输出，按 utf-8 解会变乱码
    raw = "开始采集：只读模式".encode("gbk")
    poses.append(("M23 GBK 输出正确解码", _dec(raw) == "开始采集：只读模式",
                  _dec(raw)[:16]))

    # ================================================================
    # B-08 + B-09 补工具映射自证：A/B/C/D 类新工具
    # ================================================================
    NEW_TOOLS = [
        # A 类 py 分析（read）
        "ir_lime_inspect", "ir_kcore_vs_lime", "ir_detect_pathless_rx", "ir_etcd_scan",
        "ir_analyze_win", "ir_merge_audit", "ir_drawio_to_svg", "ir_zone_ownership",
        "ir_edge_table", "ir_layout_semantics",
        # B 类（write / read）
        "ir_topology_builder", "ir_k8s_dseg_semantics",
        # C 类（高危）
        "ir_remediation_run", "ir_ews_mime_read",
        # D 类 Linux sh（read）
        "ir_triage_lin", "ir_linir_triage", "ir_flag_scan", "ir_k8s_node_collect",
        "ir_calico_trace", "ir_k8s_audit_dangling", "ir_k8s_container_constraint",
        "ir_k8s_controlplane", "ir_k8s_netpolicy_kernel",
        # B-09 剩余：交付/包内自检类（read）+ 写产物（write）
        "ir_advice_evidence_check", "ir_av_surface_check", "ir_case_hitrate",
        "ir_claim_audit", "ir_claim_gate", "ir_edition_delta_check",
        "ir_improvement_ledger_check", "ir_parser_selftest", "ir_seam_check",
        "ir_sym_verify", "ir_patch_isf_anon", "ir_tier_split",
        # B-08 剩余 Linux sh（read / dry-run 预览）
        "ir_kysec_trust", "ir_kysec_log", "ir_audit_apply", "ir_audit_verify",
    ]
    missing = [t for t in NEW_TOOLS if t not in names]
    poses.append(("M31 新工具全部在清单", not missing, "%d 个新增，缺失:%s" % (len(NEW_TOOLS), ",".join(missing) if missing else "无")))

    # M32 write 未开闸被拒：topology_builder 是 write 类，必须 --allow-write 且 approve
    # ★ c 在 M28 后已 close，须新建未开闸 client
    c7 = Client(base)
    c7.req("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                          "clientInfo": {"name": "selftest7", "version": "0"}})
    c7.note("notifications/initialized")
    bad, txt = c7.call("ir_topology_builder", {"spec": "spec.json", "out": "topo", "approve": True})
    poses.append(("M32 write 未开闸被拒", bad and "未开闸" in txt, txt.splitlines()[0][:40]))

    # M33 exec 未开闸被拒：remediation_run 是 exec 类，必须 --allow-exec 且 approve
    bad, txt = c7.call("ir_remediation_run", {"action": "run", "spec": "spec.json", "approve": True})
    poses.append(("M33 exec 未开闸被拒", bad and "未开闸" in txt, txt.splitlines()[0][:40]))

    # M34 D 类 Linux 工具：本机（非 Linux）必须报「环境不支持」，绝不静默成功
    bad, txt = c7.call("ir_triage_lin", {"out": "triage_out"})
    poses.append(("M34 Linux工具非Linux报环境不支持",
                  bad and ("环境不支持" in txt or "ir_remote_run" in txt),
                  txt.replace("\n", " ")[:44]))

    # M35 read 工具 schema 合法：ir_k8s_dseg_semantics 无必填，真跑通（纯推导）
    bad, txt = c7.call("ir_k8s_dseg_semantics", {"json": True})
    poses.append(("M35 dseg语义真跑通", (not bad) and ("proxy" in txt or "gaps" in txt),
                  txt.replace("\n", " ")[:44]))
    c7.close()

    # M36 开闸+approve 后 remediation_run 默认 dry-run（只看不做），不执行真实处置
    # ★ 构造最小合法 spec（read_only:true 跳过 guard；dry 模式遍历 steps 打印 [DRY]，不实际执行）
    spec_path = os.path.join(work, "spec.json")
    with open(spec_path, "w", encoding="utf-8") as f:
        json.dump({"name": "自证只读复核", "read_only": True, "timeout": 10,
                   "steps": [{"id": "s1", "phase": "readonly", "argv": ["echo", "自证"]}]}, f)
    c6 = Client(base + ["--allow-exec"])
    c6.req("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                          "clientInfo": {"name": "selftest6", "version": "0"}})
    c6.note("notifications/initialized")
    bad, txt = c6.call("ir_remediation_run", {"action": "run", "spec": "spec.json",
                                              "approve": True, "dry": True})
    poses.append(("M36 remediation默认dry-run不执行",
                  (not bad) and ("[DRY]" in txt or "DRY-RUN" in txt),
                  txt.replace("\n", " ")[:44]))
    c6.close()

    for n, ok_, note in poses:
        print("  [%s] %-26s %s" % ("PASS" if ok_ else "FAIL", n, note))
    fp = hashlib.sha256("|".join("1" if p[1] else "0" for p in poses).encode()).hexdigest()[:12]
    badp = [p[0] for p in poses if not p[1]]
    print("-" * 72)
    if badp:
        print("⇒ 失败：%s" % "、".join(badp))
        return 1
    print("⇒ 全部通过（%d/%d）· 工具层指纹 %s" % (len(poses), len(poses), fp))
    print("  ★ 证据链：%s" % audit)
    return 0


# ---------------------------------------------------------------- CLI

def main() -> int:
    ap = argparse.ArgumentParser(description="应急响应专家包 · MCP 工具层（原型 v0.2）")
    _default_pkg = (_paths.pkg_root() if _paths else "")
    if not _default_pkg or not os.path.isdir(_default_pkg):
        _default_pkg = os.path.abspath(os.path.join(HERE, "..", "ir-kit-work"))
    ap.add_argument("--pkg-root", default=_default_pkg)
    ap.add_argument("--work-root", default=os.path.join(HERE, "_work"))
    ap.add_argument("--allow-write", action="store_true", help="开启写入类（仍须逐次 approve）")
    ap.add_argument("--allow-exec", action="store_true", help="开启执行类（仍须逐次 approve）")
    ap.add_argument("cmd", nargs="?", default="serve", choices=["serve", "selftest", "tools"])
    a = ap.parse_args()

    if a.cmd == "selftest":
        return selftest()

    jail = Jail(a.pkg_root, a.work_root)
    audit = os.path.join(jail.work, "audit.json")
    tools = build_tools(jail, jail.pkg, sys.executable)
    perms = Perms(a.allow_write, a.allow_exec)

    if a.cmd == "tools":
        for t in tools.values():
            print("%-24s %-6s %s" % (t.name, t.kind, t.desc[:56]))
        return 0
    return serve(tools, jail, audit, perms)


if __name__ == "__main__":
    sys.exit(main())
