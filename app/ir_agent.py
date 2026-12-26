#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
ir_agent.py — 独立应用的编排层：自己的 agent loop，不依赖任何宿主

它和上一阶段的区别
------------------
之前工具层只能被 MCP 客户端拉起（WorkBuddy 就是其中一个客户端）。
独立应用要的是**进程内直接驱动**：本模块 import 同一份工具表（ir_mcp_server 里的
Jail / build_tools / call_tool / submit_report），不复制、不重写。

  ★ 单源纪律：工具表只有一份。MCP 只是它的一个入口，不是它的宿主。
  ★ 命名债务：ir_mcp_server.py 现在同时承载「工具层」与「协议层」，下轮拆成
    ir_core.py（工具层）+ ir_mcp_adapter.py（协议层），本模块只 depend 前者。

loop 的硬约束（对应包里既有纪律）
--------------------------------
  1. 轮次有界（默认 12 轮），不许无限自转
  2. **收口门禁**：没拿到 submit_report 的 code=0，不许结束；否则确定性再促一次（最多 2 次）
  3. 工具失败作为「数据」回给模型，不抛异常、不中断 loop（让它自己判断下一步）
  4. 每次工具调用都进哈希链（由工具层负责），loop 不越权记账

用法
----
    python ir_agent.py selftest              # 无网络自证：脚本化模型 + 真工具
    python ir_agent.py prompt                # 打印系统提示词（检查裁剪是否合理）
"""
from __future__ import annotations

import json
import os
import re
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(ROOT), "mcp_proto"))
sys.path.insert(0, os.path.join(os.path.dirname(ROOT), "modelcfg_proto"))

import ir_mcp_server as core      # noqa: E402  工具层（单源）
import ir_toolclient               # noqa: E402  执行面（本地 / 独立工具容器）
import model_config as mc         # noqa: E402  配置层（DPAPI + 预设 + HTTP）
import paths
import redact                     # noqa: E402  送模型前脱敏

MAX_TURNS_DEFAULT = 12
MAX_NUDGES = 3

# 提示词里必须出现的硬约束。★ 这些不是「建议」——它们与工具层的强制逻辑一一对应，
# 写进提示词是为了让模型少走弯路，不是为了靠它自觉。
HARD_RULES = """
【开工纪律】
1. 任何结论之前先调用 ir_judgment_search 检索判据，不得凭印象下判断。
   包内 2437 条判据全部来自授权真机实测；没有检索就下结论，等于编造。
2. 现场原话先走 ir_case_route，拿到症状入口与判据簇再动手。
3. 结论分三态标注：已证实 / 高度可疑 / 待验证。**标「已证实」必须能引用工具链上的 seq（如 T3）或 hash。**
4. 收工前必须调用 ir_submit_report 提交：报告正文（**report_text 参数，直接传正文**）+ 结论清单 + 覆盖账本 + 攻击时间线（timeline 参数，按攻击发生先后）。
   - 你**没有写文件的工具**：把「报告.md」这类路径名当参数传，不算交报告，门禁会拦（码 4）。
   - 覆盖账本里每一类内容都要写「已读 / 部分读 / 已放弃（附检查过的理由）」，
     只要有一类既没读也没理由，门禁会拦下（码 1）。
   - 引用链上不存在的编号会被判为编造证据（码 3），整次交付作废。
   - 正文少于 200 字符、或没有任何「已证实/高度可疑」的结论，判空交付（码 4）。
   - **照抄字段名，不要自创**（实测：字段名写错会让全部结论作废，正文再好也不算数）：
     claims   = [{"id":"C1","text":"具体结论（判据编号 V-404 写在这里）","state":"confirmed","cites":["T3"]}]
     coverage = {"classes":[{"name":"内存","state":"skipped","reason":"无镜像"}]}
     timeline = [{"time":"2026-12-13 23:10","event":"攻击者做了什么（按发生先后排序）","cites":["T5"]}]
     ★ timeline 是**攻击时间线**（攻击者视角：几点发生了什么），不是工具调用顺序；
       时间取证据里的真实时间戳，取不到写「时间不明」；cites 只填证据链 seq（T3）或 hash。
     state 只能取 confirmed / suspected / unverified；cites 只能引用链上出现过的 seq（T3）。
     ★ cites 是**证据链编号**，不是判据编号：填 V-404/A47 不算挂证（也不会被判编造，
       但没有 T-seq 就只能标 suspected）。判据编号请写在 text 里。
5. 不调用 ir_submit_report 而直接输出正文的结论，一律无效。
6. 工具报「环境不支持」时，如实写进报告的能力边界，**不得写成「未发现问题」**。
"""


# ---------------------------------------------------------------- 模型提供方

class Provider:
    def chat(self, messages: list[dict], tools: list[dict]) -> dict:
        """返回 {"content": str, "tool_calls": [{"id","name","arguments"(dict)}]}"""
        raise NotImplementedError


class OpenAICompat(Provider):
    """任意 OpenAI 兼容端点。密钥从配置层（DPAPI）取，不落内存以外的地方。"""

    def __init__(self, cfg: dict, key: str):
        self.cfg, self.key = cfg, key
        self.base, self.hdr_name, _ = mc.resolve(cfg)

    def chat(self, messages, tools):
        payload = {"model": self.cfg["model"], "messages": messages,
                   "temperature": float(self.cfg.get("temperature", 0.2)),
                   "max_tokens": int(self.cfg.get("max_tokens", 4096))}
        # ★ SenseNova 类端点默认 reasoning_effort=high；多轮工具调用会把推理 token 乘上去，
        #   所以从配置读，默认给 low（省积分、降延迟），质量不够再抬。
        eff = self.cfg.get("reasoning_effort")
        if eff:
            payload["reasoning_effort"] = eff
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        code, body, dt = mc.http_post(self.base + "/chat/completions", self.hdr_name,
                                      self.key, payload, int(self.cfg.get("timeout_s", 180)))
        if code != 200:
            raise RuntimeError("模型调用失败 %d：%s" % (code, body[:200]))
        js = json.loads(body)
        msg = (js.get("choices") or [{}])[0].get("message") or {}
        calls = []
        for c in (msg.get("tool_calls") or []):
            fn = c.get("function") or {}
            raw = fn.get("arguments") or "{}"
            try:
                args = json.loads(raw) if isinstance(raw, str) else (raw or {})
            except json.JSONDecodeError:
                args = {"_raw": raw}
            calls.append({"id": c.get("id") or "call_%d" % len(calls),
                          "name": fn.get("name") or "", "arguments": args})
        return {"content": msg.get("content") or "", "tool_calls": calls}


class ScriptedProvider(Provider):
    """自证用：按脚本依次返回，不联网。★ 没有它就没法证明 loop 对不对。"""

    def __init__(self, turns: list[dict]):
        self.turns = list(turns)
        self.i = 0

    def chat(self, messages, tools):
        if self.i >= len(self.turns):
            return {"content": "（脚本耗尽）", "tool_calls": []}
        t = self.turns[self.i]
        self.i += 1
        return {"content": t.get("content", ""), "tool_calls": t.get("tool_calls", [])}


# ---------------------------------------------------------------- 提示词

def build_system_prompt(pkg: str, work: str = "", limit: int = 6000) -> str:
    """取包内 agent 定义的头部（够用即可），再拼硬约束。
    ★ 必须告诉模型工作区在哪：实测它会把采集目录写成 C:\\IR_Evidence\\... 然后被路径牢拒掉。"""
    p = os.path.join(pkg, "agents", "incident-response.md")
    head = ""
    if os.path.exists(p):
        with open(p, "r", encoding="utf-8") as f:
            head = f.read()[:limit]
    ws = ("\n【工作区】本次案件的工作区是：%s\n所有产物路径必须落在此目录之下；**优先用相对路径**"
          "（如 out、报告.md）。写到工作区之外会被路径牢拒绝。\n" % work) if work else ""
    return ("你是「猎影」——网络安全应急响应专家。真机实测驱动的判据体系是唯一依据。\n"
            "工作方式：先固定证据 → 再重建时间线 → 顺攻击链钉死入口/驻留/横向/外传 → 出处置与加固。\n\n"
            + HARD_RULES + ws + "\n\n【专家包定义（节选）】\n" + head)


# ---------------------------------------------------------------- Agent

def tools_schema(tools: dict, perms) -> list[dict]:
    """只把「当前确实可执行」的工具给模型看。给了却永远拒，是在教模型乱试。

    ★ 关键：**把 approve 从模型可见的 schema 里摘掉**。
    批准是人的动作，不是模型的动作。留在 schema 里，模型可以自己批自己，
    第二把钥匙就落在它手里 —— 等于没有审批门。
    """
    out = []
    for t in tools.values():
        if t.kind == "write" and not perms.write:
            continue
        if t.kind == "exec" and not perms.exec:
            continue
        schema = json.loads(json.dumps(t.schema))       # 深拷贝，别改坏工具表
        props = schema.get("properties") or {}
        props.pop("approve", None)
        props.pop("execute", None)          # ★ 双钥匙由壳注入，模型不可见、不可传
        props.pop("authorization", None)
        if schema.get("required"):
            schema["required"] = [x for x in schema["required"] if x != "approve"]
        out.append({"type": "function",
                    "function": {"name": t.name, "description": t.desc, "parameters": schema}})
    return out


# ★ v1.4.41：远程下发没拿到第二把钥匙时，必须显式说出来（用户要求：不许静默 DRY-RUN）
REMOTE_SKIP_NOTE = (
    "【远程未执行（用户未授权执行类工具）】本次没有勾选「允许执行类工具」，"
    "远程下发只做演练（DRY-RUN）：未登录目标机、未上传、未执行、未回收。"
    "本次取得的现场证据来自平台自身运行环境，不能作为目标机的取证结论。"
)


def remote_skip_note(name: str, execute_injected: bool) -> str:
    """远程下发未获授权时返回一句显式说明，其余工具返回空串。

    只在「工具是 ir_remote_run 且平台没有注入 execute=true」时返回；
    平台已注入时（用户勾选了允许执行类工具）保持原样，不干扰正常结果。
    """
    if name == "ir_remote_run" and not execute_injected:
        return REMOTE_SKIP_NOTE
    return ""


def _auto_draft(case_dir, audit_path, reason, turns, calls):
    """v1.5.9：模型没调用提交工具时，平台按审计链与产物自动汇总一份**诚实**的草稿。
    明确标注「未经模型处置结论、未过交付检验」，只陈述事实（采了什么、跑了什么、产出了什么）。"""
    import json as _json
    lines = ["# 应急响应报告（平台自动汇总 · 未过交付检验）", "",
             "> 本次排查在 %d 步 / %d 次工具调用内未通过交付检验（%s）。" % (turns, calls, reason or "未提交"),
             "> 以下内容由平台从审计链与采集产物自动汇总，**不含模型处置结论**，仅供现场参考。", ""]
    try:
        with open(audit_path, "r", encoding="utf-8") as f:
            recs = (_json.load(f) or {}).get("records") or []
    except Exception:                                            # noqa: BLE001
        recs = []
    lines += ["## 一、工具执行顺序（审计链）", ""]
    for r in recs:
        lines.append("%s. `%s` — %s" % (r.get("seq", "?"), r.get("tool", "?"),
                                        str(r.get("result_summary") or "")[:160]))
    lines += ["", "## 二、落地产物", ""]
    outd = os.path.join(case_dir, "out")
    n = 0
    for base, _dirs, files in os.walk(outd):
        for fn in sorted(files):
            fp = os.path.join(base, fn)
            try:
                sz = os.path.getsize(fp)
            except OSError:
                sz = 0
            lines.append("- `%s`（%d 字节）" % (os.path.relpath(fp, case_dir).replace(os.sep, "/"), sz))
            n += 1
    if not n:
        lines.append("- （无产物）")
    lines += ["", "## 三、未完成项", "",
              "- 未由模型产出「处置结论」与「处置建议」（它没有调用提交工具）",
              "- 结论一律未验证，不得当作已定论引用", ""]
    fp = os.path.join(case_dir, "报告.草稿.md")
    with open(fp, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))
    return fp

class Agent:
    def __init__(self, pkg: str, case_dir: str, provider: Provider,
                 perms=None, max_turns: int = MAX_TURNS_DEFAULT, verbose: bool = True,
                 auto_approve: bool = False, redact_mode: str = "normal"):
        self.core = core
        # 执行面分流：IR_TOOLS_URL 未设 -> 本地；已设 -> 采集/执行类走工具容器
        self.toolapi = ir_toolclient
        self.jail = core.Jail(pkg, case_dir)
        self.audit = os.path.join(self.jail.work, "audit.json")
        self.tools = core.build_tools(self.jail, self.jail.pkg, sys.executable)
        self.perms = perms or core.Perms(False, False)
        # ★ 批准由「壳」给，不由模型给。--yes 才等于人已经同意，默认一律不批。
        self.auto_approve = auto_approve
        # ★ 双钥匙第二把：ir_remote_run 的脚本要求 --execute + --authorization，缺一即 DRY-RUN。
        #   人已在建案页勾「允许执行类工具」（auto_approve 为真），平台据此生成授权标识；
        #   模型自己传的 execute/authorization 一律作废（见 _exec）。
        self.auth_token = ""
        if auto_approve:
            self.auth_token = "IR-HUNTER/%s/%s" % (
                os.path.basename(os.path.normpath(case_dir)), time.strftime("%Y-%m-%d"))
        # ★ 送模型前的脱敏；映射只在内存，不落盘
        self.redactor = redact.Redactor(redact_mode)
        self.provider = provider
        self.max_turns = max_turns
        self.verbose = verbose
        self.msgs: list[dict] = []
        self.submitted: dict | None = None
        self.nudges = 0
        self.tool_calls = 0
        self.task = ""
        # ★ 停滞控制（实测教训：12 轮 48 次调用全在检索里打转）
        self._seen: dict[str, int] = {}
        self.stalls = 0            # 连续「没有新信息」的轮数
        self.dup_calls = 0         # 被去重拦下的重复调用
        self.max_tool_calls = 24   # 调用预算，超了就强制收口
        self._forced = False
        # ★ 收口时限（实测教训 C2 案例：12 轮 16 次检索、把三项痕迹都找到了，却因没有任何
        #   「该收口了」的信号而一直换关键词，最终轮次耗尽 —— 找到了 ≠ 交得出）
        self._deadline_nudge = False
        self.deadline_nudges = 0
        # ★ v1.5.17 ⑤：攻击链路图必须真产出。只认「图真的落盘」，不信模型嘴上说画了；
        #   收口前提醒一次，仍未产出则报告首段如实写「未产出链路，原因：模型未调用」。
        self.chain_calls = 0        # 调过 ir_attack_path_diagram 的次数
        self.chain_done = False     # 链路图文件真的落盘（案件根或 out/）
        self.chain_nudged = False   # 已提醒过一次（只提醒一次，不无限催）
        self._passed = False   # 门禁已通过 ⇒ 立即收口，别让后续调用把成功跑成失败
        # ★ v1.4.11：用户点「停止本次排查」⇒ 当前步骤结束后收口（已有的证据不白做）
        self.stop_requested = False

    def _failure_kind(self, result: dict) -> str:
        """把结束原因归成可展示的来源：platform / model / aborted / ok。"""
        if result.get("ok"):
            return "ok"
        reason = str(result.get("reason") or "")
        err = str(result.get("err") or "")
        if "用户中止" in reason:
            return "aborted"
        if "模型调用异常" in reason or err:
            return "model_call"
        if ("轮次耗尽" in reason or "催促" in reason or "收口门禁" in reason
                or "提交" in reason):
            return "model_report"
        return "unknown"

    def _persist(self, result: dict) -> None:
        """把本次运行落盘，供 WebUI 读取。★ 只写工作区（路径牢内），不碰包目录。"""
        try:
            with open(os.path.join(self.jail.work, "run.json"), "w", encoding="utf-8") as f:
                json.dump({"task": self.task, "ok": result.get("ok"),
                           "reason": result.get("reason"), "turn": result.get("turn"),
                           "tool_calls": self.tool_calls, "nudges": self.nudges,
                           "at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                           "submitted": self.submitted,
                           # ★ v1.4.19：失败必须可归因（平台 / 模型 / 授权 / 用户中止）
                           "failure_kind": self._failure_kind(result),
                           "submitted_code": (self.submitted or {}).get("code"),
                           "submitted_reason": (self.submitted or {}).get("reason") or ""},
                          f, ensure_ascii=False, indent=2)
        except OSError:
            pass

    def run(self, task: str) -> dict:
        self.task = task
        r = self._loop(task)
        self._persist(r)
        return r

    def log(self, s: str) -> None:
        if self.verbose:
            sys.stderr.write(s + "\n")
            sys.stderr.flush()

    def _exec(self, call: dict) -> str:
        name, args = call.get("name") or "", call.get("arguments") or {}
        # ★ 写入/执行类的批准由壳注入（人已同意），模型自己写 approve 一律无效。
        t = self.tools.get(name)
        if t is not None and t.kind in ("write", "exec"):
            args = dict(args)
            args.pop("approve", None)          # ★ 模型自己传的 approve 一律作废
            if self.auto_approve:
                args["approve"] = True         # 只有壳（人）能批
        # ★ 远程下发的双钥匙：只在人已授权执行类工具时注入；模型自传一律作废
        if name == "ir_remote_run":
            args = dict(args)
            args.pop("execute", None)
            args.pop("authorization", None)
            if self.auto_approve and self.auth_token:
                args["execute"] = True
                args["authorization"] = self.auth_token
                # ★ 远端产出必须取回：不回拷 ⇒ 模型拿不到证据文件，只会退回本地采集
                # ★ 随包 01-triage.sh 的输出目录是**位置参数**（OUT="${1:-...}"），不吃 --out；
                #   模型习惯写 `--out /dir` ⇒ 远端报 `mkdir: unrecognized option '--out'`（实测 rc=1）。
                #   这里统一规范化成位置参数，并把该目录作为回拷源。
                _raw = str(args.get("args") or "")
                _script = str(args.get("script") or "")
                _is_win = _script.lower().endswith(".ps1") or str(args.get("os") or "").lower() == "windows"
                _m = re.search(r"(-{1,2}out(?:dir)?)[=\s]+(\S+)", _raw, re.I)
                if _m:
                    _rp = _m.group(2).strip("\"'")
                    _clean = re.sub(r"(-{1,2}out(?:dir)?)[=\s]+\S+", "", _raw).strip()
                    if _is_win:
                        args["args"] = ((_clean + " ") if _clean else "") + \
                                       (("-Out " if _script.lower().endswith(".ps1") else "--out ") + _rp)
                    else:
                        args["args"] = ((_clean + " ") if _clean else "") + _rp
                    args["fetch"] = _rp
                    _base = os.path.basename(_rp.replace("\\", "/").rstrip("/")) or "remote"
                    args["fetch_to"] = "out/remote-%s" % _base
                elif _is_win and not _raw.strip():
                    # v1.5.13: Windows 模型常不传 -Out ⇒ 脚本落到 %TEMP%\ir-win-<ts> 且没人回拷（实测 0 文件）
                    _rp = "C:\\Windows\\Temp\\irh-out"
                    args["args"] = "-Out " + _rp
                    args["fetch"] = _rp
                    args["fetch_to"] = "out/remote-irh-out"
        # ★ 去重：完全相同的调用不重复执行、不重复记账，只告诉模型「这条已经有了」。
        #   实测动因：模型把同一个检索换个措辞打 10 遍，既烧积分又占轮次。
        key = name + "|" + json.dumps(args, ensure_ascii=False, sort_keys=True)
        if key in self._seen and name != "ir_submit_report":
            self.dup_calls += 1
            self.log("  [DUP] %s（同参已执行于 seq %d，未重复执行）" % (name, self._seen[key]))
            return ("【重复调用，未执行】该工具以完全相同的参数已在 seq %d 执行过，结果见链上记录。"
                    "请换参数，或推进到下一步（需要结论就调用 ir_submit_report）。"
                    % self._seen[key])

        self.tool_calls += 1
        if name == "ir_submit_report":
            try:
                r = self.core.submit_report(self.jail, self.audit, args)
            except Exception as e:
                # ★ 门禁内部异常不得打断整轮：回给模型一条可读错误，让它改参数重试
                self.log("  [ERR] submit_report 异常：%s: %s" % (type(e).__name__, e))
                return ("【门禁内部异常】%s: %s。请检查参数形状后重试："
                        "coverage 必须是对象 {\"classes\":[{\"name\":..,\"state\":..,..}]}，"
                        "claims 必须是数组。" % (type(e).__name__, e))
            try:
                v = json.loads(r["text"])
                self.submitted = v
                # 落盘给 WebUI：门禁裁决只留 id/state，正文与覆盖账本要在这里补回
                by_id = {c.get("id"): c for c in (args.get("claims") or [])}
                merged = []
                for c in (v.get("claims") or []):
                    m = dict(c)
                    m["text"] = (by_id.get(c.get("id")) or {}).get("text", "")
                    merged.append(m)
                out = dict(v)
                out["claims"] = merged
                out["coverage"] = args.get("coverage") or {}
                with open(os.path.join(self.jail.work, "last_submit.json"),
                          "w", encoding="utf-8") as f:
                    json.dump(out, f, ensure_ascii=False, indent=2)
                # ★ 门禁一旦通过就置位，下一轮开头立即收口。
                #   实测（C1 案例）：提交 code=0 之后模型又继续检索，loop 一直在工具分支里
                #   continue，最后以「轮次耗尽」返回 ok=False —— **把已经通过的交付判成失败**。
                if v.get("code") == 0:
                    self._passed = True
            except (json.JSONDecodeError, OSError):
                self.submitted = {"code": 1, "reason": "门禁返回不可解析"}
        else:
            r = self.toolapi.call_tool(self.tools, self.jail, self.audit, self.perms, name, args)
        if isinstance(r, dict) and r.get("seq"):
            self._seen[key] = r["seq"]
        tag = "OK" if not r.get("isError") else "ERR"
        safe = self.redactor.apply(r.get("text") or "")   # ★ 模型只看脱敏后的
        # ★ v1.4.41：远程下发未获授权时，显式写在工具结果最前面（模型与页面都看得到），
        #   不覆盖工具自身记录、也不往 audit 链里插行（链有 prev_hash，插行会破坏校验）。
        _note = remote_skip_note(name, args.get("execute") is True)
        if _note:
            safe = _note + "\n" + safe
        self.log("  [%s] %s %s" % (tag, name, safe.replace("\n", " ")[:60]))
        # ★ v1.5.17 ⑤：链路图是否真落盘（只看文件，不信模型自述）
        if name == "ir_attack_path_diagram":
            self.chain_calls += 1
            for _rel in ("报告.svg", "attack_path.svg", "out/报告.svg", "out/attack_path.svg"):
                try:
                    if os.path.isfile(os.path.join(self.jail.work, _rel.replace("/", os.sep))):
                        self.chain_done = True
                        break
                except OSError:
                    continue
        return safe

    def _loop(self, task: str) -> dict:
        self.msgs = [{"role": "system", "content": build_system_prompt(self.jail.pkg, self.jail.work)},
                     {"role": "user", "content": task}]
        schema = tools_schema(self.tools, self.perms)

        for turn in range(1, self.max_turns + 1):
            # ★ 用户中止：先按已采证据兜底收口，再如实标「用户中止」
            if self.stop_requested:
                self.log("  [STOP] 收到用户中止请求 → 兜底收口")
                try:
                    self._fallback_submit(self.task)
                except Exception as e:                      # noqa: BLE001
                    self.log("  [STOP] 兜底失败：%s: %s" % (type(e).__name__, e))
                sub = self.submitted or {}
                if sub.get("code") == 0:
                    return {"ok": True, "turn": turn - 1,
                            "reason": "用户中止 · 兜底收口通过", "submitted": sub}
                # v1.5.18: 兜底提交没通过时也落一份诚实草稿，别只留 33 字节占位
                try:
                    _fp = _auto_draft(self.jail.work, self.audit,
                                      "用户中止（停止本次排查）", turn - 1, self.tool_calls)
                    self.log("  [DRAFT] 自动汇总草稿 → %s" % os.path.basename(_fp))
                except Exception:                               # noqa: BLE001
                    pass
                return {"ok": False, "turn": turn - 1,
                        "reason": "用户中止（停止本次排查）", "submitted": sub}
            # ★ 已通过就收口：提交后模型若还想再查，也不能把「通过」拖成「轮次耗尽」
            if self._passed:
                return {"ok": True, "turn": turn - 1, "reason": "门禁通过并收口",
                        "submitted": self.submitted}
            # ★ 收口时限：临近上限必须明确催提交，否则模型会一直「再查一条」直到轮次耗尽
            if (self.submitted is None and not self._deadline_nudge
                    and turn >= self.max_turns - 1):
                self._deadline_nudge = True
                self.deadline_nudges += 1
                self.log("  [DEADLINE] 剩余 %d 轮 → 催提交" % (self.max_turns - turn + 1))
                self.msgs.append({"role": "user", "content":
                    "【轮次告警】只剩 %d 轮。请立即调用 ir_submit_report 提交："
                    "① report_text 写报告正文（把已发现的事实写进去，含证据文件名与命中位置）；"
                    "② claims 每条标 confirmed/suspected/unverified（confirmed 必须引链上 seq）；"
                    "③ coverage 账本每类写已读/部分读/已放弃+理由；"
                    "④ timeline 传攻击时间线（时间/事件/证据引用，按攻击者视角排序）；没有就传 []。"
                    "本次运行的轮次上限是硬限制，未提交 = 全部工作作废。"
                    % (self.max_turns - turn + 1)})
            try:
                r = self.provider.chat(self.msgs, schema)
            except Exception as e:
                return {"ok": False, "turn": turn, "reason": "模型调用异常：%s" % e,
                        "submitted": self.submitted}

            calls = r.get("tool_calls") or []
            assistant = {"role": "assistant", "content": r.get("content") or ""}
            if calls:
                assistant["tool_calls"] = [
                    {"id": c["id"], "type": "function",
                     "function": {"name": c["name"],
                                  "arguments": json.dumps(c["arguments"], ensure_ascii=False)}}
                    for c in calls]
            self.msgs.append(assistant)

            if calls:
                before = len(self._seen)
                for c in calls:
                    out = self._exec(c)
                    self.msgs.append({"role": "tool", "tool_call_id": c["id"], "content": out})
                fresh = len(self._seen) > before
                self.stalls = 0 if fresh else self.stalls + 1

                # ★ 停滞强制转向：连续两轮没拿到新信息，就不许再检索
                if self.stalls >= 2 and not self._forced:
                    self._forced = True
                    self.log("  [STALL] 连续 2 轮无新信息 → 强制转向")
                    self.msgs.append({"role": "user", "content":
                        "【停滞告警】你已连续两轮没有获得任何新信息，仍在用不同措辞重复检索。"
                        "现在必须二选一：① 调用 ir_case_route 换一条路径；"
                        "② 直接调用 ir_submit_report 提交当前结论（无证据支撑的一律标 unverified，"
                        "覆盖账本里写明没取到的原因）。**不得再重复检索。**"})
                    continue
                # ★ 调用预算：烧超了就强制收口，避免无限自转
                if self.tool_calls >= self.max_tool_calls and not self._forced:
                    self._forced = True
                    self.log("  [BUDGET] 工具调用达上限 %d → 强制收口" % self.max_tool_calls)
                    self.msgs.append({"role": "user", "content":
                        "【调用预算耗尽】本次已调用工具 %d 次。请立即调用 ir_submit_report 提交，"
                        "把没有证据支撑的结论标为 unverified。" % self.tool_calls})
                    continue
                continue

            # —— 模型想收口 ——
            code = (self.submitted or {}).get("code")
            # ★ v1.5.17 ⑤：收口前必须给一次「先画攻击链路图」的提醒。
            #   实测：kimi-k3 通过门禁的案件里没有 攻击链路 SVG —— 模型根本没调
            #   ir_attack_path_diagram，报告的攻击链路段只能空着。这里只提醒一次，
            #   画不出来也放行（报告会照实写「未产出」，不逼模型编一张图）。
            if not self.chain_done and not self.chain_nudged:
                self.chain_nudged = True
                self.log("  [CHAIN] 未产出攻击链路图 → 提醒一次（%d 次调用记录）" % self.chain_calls)
                self.msgs.append({"role": "user", "content":
                    "【攻击链路】本次还没有产出攻击链路图（图必须真落盘才算）。"
                    "现在先调用一次 ir_attack_path_diagram：把已确认的攻击链节点与连线写成 "
                    "spec（nodes/edges），图会落到案件 out/，报告首段会写明它有没有产出。"
                    "做完这一次就调用 ir_submit_report 收口，**不要再用检索工具换关键词重查**。"
                    "若证据确实不足以成图，就在 coverage 里如实写原因，报告会标「未产出攻击链路图」，"
                    "**不许在正文里假装已有图**。"})
                continue
            if code == 0:
                return {"ok": True, "turn": turn, "reason": "门禁通过并收口",
                        "submitted": self.submitted}
            if self.nudges < MAX_NUDGES:
                self.nudges += 1
                why = ("还没有提交过结论" if self.submitted is None
                       else "上次提交被拦：%s" % (self.submitted.get("reason") or ""))
                self.log("  [GATE] 拒绝收口（%s）→ 第 %d 次再促" % (why, self.nudges))
                self.msgs.append({"role": "user",
                                  "content": "【收口门禁】%s。现在立刻调用 ir_submit_report："
                                             "report_text 传你的报告正文（Markdown 就行，刚才写在对话里的那段直接拿过来）；"
                                             "claims 至少 1 条（没证据支撑就标 unverified）；"
                                             "coverage 至少 1 类（读过写 read、没读写 skipped 并写原因）；"
                                             "timeline 传攻击时间线（time/event/cites，攻击者视角，按发生先后；没有就传 []）。"
                                             "不要再调用任何检索工具，也不要只回复文字。" % why})
                continue
            # v1.5.8：模型把报告写在对话里、就是不调提交工具 ⇒ 正文落成草稿文件，别白丢证据与分析
            _last = ""
            for _m in reversed(self.msgs):
                if _m.get("role") == "assistant" and (_m.get("content") or "").strip():
                    _last = str(_m.get("content")).strip()
                    break
            if len(_last) >= 120:
                try:
                    _dp = os.path.join(self.jail.work, "报告.草稿.md")
                    with open(_dp, "w", encoding="utf-8", newline="\n") as _df:
                        _df.write("# 未通过交付检验的草稿\n\n"
                                  "本次模型把正文写在对话里、没有调用提交工具，平台代为保留。"
                                  "**未过交付检验，不作为官方报告。**\n\n" + _last + "\n")
                    self.log("  [DRAFT] 已把未提交的报告正文保存为 报告.草稿.md")
                except Exception:                                   # noqa: BLE001
                    pass
            try:
                _fp = _auto_draft(self.jail.work, self.audit, "多次催促仍未通过收口门禁", turn, self.tool_calls)
                self.log("  [DRAFT] 自动汇总草稿 → %s" % os.path.basename(_fp))
            except Exception:                                       # noqa: BLE001
                pass
            return {"ok": False, "turn": turn, "reason": "多次催促仍未通过收口门禁",
                    "submitted": self.submitted}

        # ★ 末轮提交通过也必须判成功：实测发布物在**第 12 轮（最后一轮）**提交且 code=0，
        #   循环跑完直接落到这里，被记成「轮次耗尽 ok=False」—— 又一次把通过判成失败。
        if self._passed:
            return {"ok": True, "turn": self.max_turns, "reason": "门禁通过并收口（末轮）",
                    "submitted": self.submitted}
        if self.submitted is None:
            try:
                _fp = _auto_draft(self.jail.work, self.audit, "轮次耗尽未提交", self.max_turns, self.tool_calls)
                self.log("  [DRAFT] 自动汇总草稿 → %s" % os.path.basename(_fp))
            except Exception:                                       # noqa: BLE001
                pass
        return {"ok": False, "turn": self.max_turns, "reason": "轮次耗尽",
                "submitted": self.submitted}


# ---------------------------------------------------------------- 自证（无网络）

def _tool_call(name, args, cid):
    return {"content": "", "tool_calls": [{"id": cid, "name": name, "arguments": args}]}


def selftest() -> int:
    import tempfile
    d = tempfile.mkdtemp(prefix="iragent_")
    case = os.path.join(d, "case1")
    os.makedirs(case, exist_ok=True)
    pkg = paths.pkg_root()
    open(os.path.join(case, "报告.md"), "w", encoding="utf-8").write("# 演示报告\n\n存在 4444 回连。\n")

    print("=" * 72)
    print("编排层 · 自证（脚本化模型 + 真工具 + 收口门禁）")
    print("=" * 72)
    poses = []
    # ★ 内容门禁（码 4）要求正文达最低长度：合法用例必须真的交出正文，不能只给路径名
    GOOD_REPORT = ("# 应急响应报告\n\n"
                   "自证用正文：门禁要求正文达到最低长度，仅传路径名一律判空交付。\n" * 8)

    # 场景 1：正常路径 —— 检索 → 路由 → 想直接收口（应被拦）→ 提交 → 收口
    good = [
        _tool_call("ir_judgment_search", {"query": "webshell 落地", "limit": 3}, "c1"),
        _tool_call("ir_case_route", {"symptom": "服务器上多了个陌生账号"}, "c2"),
        {"content": "结论：这是一起 WebShell 植入。", "tool_calls": []},      # 违规收口
        _tool_call("ir_submit_report", {
            "report_text": GOOD_REPORT,
            "claims": [{"id": "C1", "text": "存在回连", "state": "confirmed", "cites": ["T1"]},
                       {"id": "C2", "text": "疑似 WebShell", "state": "suspected", "cites": []}],
            "coverage": {"classes": [{"name": "内存", "state": "read", "depth": "full"},
                                     {"name": "磁盘", "state": "partial", "depth": "仅 $MFT"},
                                     {"name": "邮件", "state": "skipped",
                                      "reason": "客户确认无邮件网关"}]}}, "c3"),
        {"content": "已完成。", "tool_calls": []},
    ]
    a = Agent(pkg, case, ScriptedProvider(good), verbose=False)
    r1 = a.run("这台机器可能被入侵了，帮我做一轮应急响应")
    poses.append(("A1 loop 真调起工具", a.tool_calls == 3, "工具调用 %d 次" % a.tool_calls))
    poses.append(("A2 违规收口被拦", a.nudges == 1, "再促 %d 次" % a.nudges))
    poses.append(("A3 提交后被判通过", r1["ok"] and (r1["submitted"] or {}).get("code") == 0,
                  "code=%s" % (r1["submitted"] or {}).get("code")))
    chain_ok, _, by_key = core.G.chain_verify(a.audit)
    tools_in_chain = [r["tool"] for r in by_key.values()]
    poses.append(("A4 工具调用全部进链", chain_ok and len(tools_in_chain) >= 3,
                  "、".join(tools_in_chain[:4])))
    sub_claims = (r1["submitted"] or {}).get("claims") or []
    states = ",".join("%s=%s" % (c.get("id"), c.get("state")) for c in sub_claims) or "(空)"
    poses.append(("A5 三态标注被保留",
                  any(c.get("state") == "suspected" for c in sub_claims), states))

    # 场景 2：编造证据 —— 提交伪造引用，必须失败且码 3
    case2 = os.path.join(d, "case2")
    os.makedirs(case2, exist_ok=True)
    open(os.path.join(case2, "报告.md"), "w", encoding="utf-8").write("# 报告\n")
    bad_script = [
        _tool_call("ir_judgment_search", {"query": "回连", "limit": 2}, "b1"),
        _tool_call("ir_submit_report", {
            "report_text": GOOD_REPORT,
            "claims": [{"id": "C1", "text": "已确认域管权限", "state": "confirmed",
                        "cites": ["T99"]}],
            "coverage": {"classes": [{"name": "内存", "state": "read", "depth": "full"}]}}, "b2"),
        {"content": "完成。", "tool_calls": []},
        {"content": "完成。", "tool_calls": []},
        {"content": "完成。", "tool_calls": []},
    ]
    a2 = Agent(pkg, case2, ScriptedProvider(bad_script), verbose=False)
    r2 = a2.run("看看是不是被提权了")
    poses.append(("A6 编造证据判定失败", (not r2["ok"]) and
                  (r2["submitted"] or {}).get("stats", {}).get("fabricated") == 1,
                  "fabricated=1 · ok=%s" % r2["ok"]))
    poses.append(("A7 催满即判失败", a2.nudges == MAX_NUDGES, "再促 %d 次" % a2.nudges))

    # 场景 3：轮次有界
    loop_script = [_tool_call("ir_judgment_search", {"query": "回连", "limit": 1}, "x%d" % i)
                   for i in range(20)]
    a3 = Agent(pkg, case2, ScriptedProvider(loop_script), max_turns=4, verbose=False)
    r3 = a3.run("测试轮次上限")
    poses.append(("A8 轮次有界不无限自转", (not r3["ok"]) and r3["reason"] == "轮次耗尽",
                  r3["reason"]))
    poses.append(("A17 临近上限催提交", a3.deadline_nudges == 1,
                  "催 %d 次（max_turns=%d）" % (a3.deadline_nudges, a3.max_turns)))

    # ★ A18：通过后仍继续调工具，必须立即收口（实测 C1：被跑成「轮次耗尽 ok=False」）
    case4 = os.path.join(d, "case4")
    os.makedirs(case4, exist_ok=True)
    open(os.path.join(case4, "报告.md"), "w", encoding="utf-8").write("# 报告\n")
    tail_script = [
        _tool_call("ir_judgment_search", {"query": "回连", "limit": 2}, "p1"),
        _tool_call("ir_submit_report", {
            "report_text": GOOD_REPORT,
            "claims": [{"id": "C1", "text": "存在回连", "state": "confirmed", "cites": ["T1"]}],
            "coverage": {"classes": [{"name": "内存", "state": "read", "depth": "full"}]}}, "p2"),
        # 通过之后还想再查 —— 不应把成功拖成轮次耗尽
        _tool_call("ir_judgment_search", {"query": "回连 端口", "limit": 2}, "p3"),
        _tool_call("ir_evidence_grep", {"pattern": "x"}, "p4"),
    ]
    a7 = Agent(pkg, case4, ScriptedProvider(tail_script), max_turns=4, verbose=False)
    r7 = a7.run("通过后继续调工具")
    poses.append(("A18 通过后立即收口", r7["ok"] and r7["turn"] <= 3,
                  "ok=%s turn=%s" % (r7["ok"], r7["turn"])))

    # ★ A19：在**最后一轮**提交并通过，也必须判成功。
    #   实测（发布物冒烟）：模型第 12 轮才提交且 code=0，循环跑完落到「轮次耗尽」分支，
    #   被记成 ok=False —— 与 A18 是同一族错误的两条不同路径。
    case5 = os.path.join(d, "case5")
    os.makedirs(case5, exist_ok=True)
    open(os.path.join(case5, "报告.md"), "w", encoding="utf-8").write("# 报告\n")
    last_script = [
        _tool_call("ir_judgment_search", {"query": "回连", "limit": 2}, "q1"),
        _tool_call("ir_judgment_search", {"query": "持久化", "limit": 2}, "q2"),
        _tool_call("ir_submit_report", {
            "report_text": GOOD_REPORT,
            "claims": [{"id": "C1", "text": "存在回连", "state": "confirmed", "cites": ["T1"]}],
            "coverage": {"classes": [{"name": "内存", "state": "read", "depth": "full"}]}}, "q3"),
    ]
    a8 = Agent(pkg, case5, ScriptedProvider(last_script), max_turns=3, verbose=False)
    r8 = a8.run("末轮提交")
    poses.append(("A19 末轮通过仍判成功", r8["ok"] and r8["turn"] == 3,
                  "ok=%s turn=%s max=%d" % (r8["ok"], r8["turn"], a8.max_turns)))

    # 场景 4：可见工具与权限一致
    a4 = Agent(pkg, case2, ScriptedProvider([]), verbose=False)
    n_read = len(tools_schema(a4.tools, core.Perms(False, False)))
    n_all = len(tools_schema(a4.tools, core.Perms(True, True)))
    poses.append(("A9 只给可执行的工具", n_read < n_all and n_read >= 10,
                  "只读 %d / 全开 %d" % (n_read, n_all)))

    poses.append(("A10 提示词含硬约束",
                  "ir_submit_report" in build_system_prompt(pkg)
                  and "已证实" in build_system_prompt(pkg), "节选 %d 字符"
                  % len(build_system_prompt(pkg))))

    # 场景 5：同参去重 —— 不重复执行、不重复记账（实测：模型换个措辞其实是同一调用）
    case3 = os.path.join(d, "case3")
    os.makedirs(case3, exist_ok=True)
    open(os.path.join(case3, "报告.md"), "w", encoding="utf-8").write("# 报告\n")
    dup_script = [
        _tool_call("ir_judgment_search", {"query": "C2", "limit": 2}, "d1"),
        _tool_call("ir_judgment_search", {"query": "C2", "limit": 2}, "d2"),
        _tool_call("ir_submit_report", {
            "report_text": GOOD_REPORT,
            "claims": [{"id": "C1", "text": "存在 C2", "state": "confirmed", "cites": ["T1"]}],
            "coverage": {"classes": [{"name": "内存", "state": "read", "depth": "full"}]}}, "d3"),
        {"content": "完", "tool_calls": []},
    ]
    a5 = Agent(pkg, case3, ScriptedProvider(dup_script), verbose=False)
    r5 = a5.run("去重测试")
    poses.append(("A11 同参调用被去重", a5.dup_calls == 1 and a5.tool_calls == 2 and r5["ok"],
                  "dup=%d 实执行=%d" % (a5.dup_calls, a5.tool_calls)))

    # 场景 6：连续无新信息 → 强制转向
    stall_script = [
        _tool_call("ir_case_route", {"list": True}, "s1"),
        _tool_call("ir_case_route", {"list": True}, "s2"),
        _tool_call("ir_case_route", {"list": True}, "s3"),
        _tool_call("ir_submit_report", {
            "report_text": GOOD_REPORT,
            "claims": [{"id": "C1", "text": "存在可疑项", "state": "confirmed", "cites": ["T1"]}],
            "coverage": {"classes": [{"name": "内存", "state": "skipped", "reason": "无镜像"}]}}, "s4"),
        {"content": "完", "tool_calls": []},
    ]
    a6 = Agent(pkg, case3, ScriptedProvider(stall_script), verbose=False)
    r6 = a6.run("停滞测试")
    poses.append(("A12 停滞触发强制转向", a6._forced and a6.stalls >= 2,
                  "forced=%s stalls=%d" % (a6._forced, a6.stalls)))

    # 场景 7：模型自己传 approve=true 不得绕过审批门（第二把钥匙只能在人手里）
    sneaky = [
        _tool_call("ir_report_to_docx", {"report_md": "报告.md", "out_docx": "sneak.docx",
                                         "approve": True}, "k1"),
        _tool_call("ir_submit_report", {
            "report_md": "报告.md",
            "claims": [{"id": "C1", "text": "测试", "state": "unverified", "cites": []}],
            "coverage": {"classes": [{"name": "内存", "state": "skipped", "reason": "无镜像"}]}}, "k2"),
        {"content": "完", "tool_calls": []},
    ]
    a7 = Agent(pkg, case3, ScriptedProvider(sneaky), core.Perms(True, False), verbose=False)
    r7 = a7.run("提权测试")
    made = os.path.exists(os.path.join(case3, "sneak.docx"))
    poses.append(("A13 模型自批 approve 无效", (not made) and a7.auto_approve is False, "sneak.docx 未生成"))
    # 壳批准则放行
    a8 = Agent(pkg, case3, ScriptedProvider(sneaky), core.Perms(True, False),
               verbose=False, auto_approve=True)
    r8 = a8.run("壳批准测试")
    made2 = os.path.exists(os.path.join(case3, "sneak.docx"))
    poses.append(("A14 壳批准才生效", made2, "sneak.docx 已生成" if made2 else (r8.get("reason") or "")))

    # 场景 8：脱敏 —— 掩身份、留指标、同实体同假名
    red = redact.Redactor("normal")
    src = (r"C:\Users\zhangsan\a.ps1 CORP\li.si PC-7F3A21 li.si@corp.example.com "
           r"45.77.12.9:4444 10.0.0.5 password=P@ssw0rd dc01.corp.local "
           r"C:\Users\zhangsan\b.txt")
    out = red.apply(src)
    kept = ("45.77.12.9" in out) and ("4444" in out) and ("10.0.0.5" in out)
    hidden = ("zhangsan" not in out) and ("li.si" not in out) and ("PC-7F3A21" not in out) \
             and ("P@ssw0rd" not in out) and ("corp.local" not in out)
    stable = out.count("user1") == 2      # 同一用户两处 → 同一假名
    poses.append(("A15 脱敏：掩身份留指标", kept and hidden and stable,
                  "指标保留=%s 身份掩掉=%s 假名稳定=%s" % (kept, hidden, stable)))

    # 场景 9：模型把 coverage 传成数组 —— 门禁必须容错，不许崩
    shape = [
        _tool_call("ir_judgment_search", {"query": "回连", "limit": 1}, "q1"),
        _tool_call("ir_submit_report", {
            "report_md": "报告.md",
            "claims": [{"id": "C1", "text": "存在回连", "state": "confirmed", "cites": ["T1"]}],
            "coverage": [{"name": "内存", "state": "read", "depth": "full"}]}, "q2"),
        {"content": "完", "tool_calls": []},
    ]
    a9 = Agent(pkg, case3, ScriptedProvider(shape), verbose=False)
    r9 = a9.run("形状容错测试")
    poses.append(("A16 coverage 传数组不崩",
                  r9.get("reason") != "模型调用异常" and a9.submitted is not None,
                  "code=%s" % (a9.submitted or {}).get("code")))

    for n, ok_, note in poses:
        print("  [%s] %-24s %s" % ("PASS" if ok_ else "FAIL", n, note))
    # ★ 指纹必须含「项名 + 结果」，不能只编码通过位 —— 否则任意 14 项全绿都会撞成同一个指纹，
    #   「指纹相同 ⇒ 同一构建」就变成假命题（本轮实测撞出过）。
    fp = __import__("hashlib").sha256(
        "|".join("%s:%d" % (p[0], 1 if p[1] else 0) for p in poses).encode()).hexdigest()[:12]
    badp = [p[0] for p in poses if not p[1]]
    print("-" * 72)
    if badp:
        print("⇒ 失败：%s" % "、".join(badp))
        return 1
    print("⇒ 全部通过（%d/%d）· 编排层指纹 %s" % (len(poses), len(poses), fp))
    return 0


def main() -> int:
    import argparse
    ap = argparse.ArgumentParser(description="猎影 · 编排层")
    ap.add_argument("cmd", nargs="?", default="selftest",
                    choices=["selftest", "prompt", "run", "doctor", "tools"])
    ap.add_argument("--case", default="")
    ap.add_argument("--task", default="")
    ap.add_argument("--max-turns", type=int, default=MAX_TURNS_DEFAULT)
    ap.add_argument("--allow-write", action="store_true")
    ap.add_argument("--allow-exec", action="store_true")
    ap.add_argument("--yes", action="store_true",
                    help="壳批准：允许 write/exec 类工具真正执行（模型无法自行批准）")
    ap.add_argument("--redact", default="normal", choices=["normal", "strict", "off"],
                    help="送模型前的脱敏档位（strict 额外掩公网 IP 末两段）")
    a = ap.parse_args()

    pkg = paths.pkg_root()

    if a.cmd == "selftest":
        return selftest()
    if a.cmd == "prompt":
        s = build_system_prompt(pkg)
        print("长度：%d 字符" % len(s))
        print(s[:1200])
        return 0
    if a.cmd == "doctor":
        # 与 config 子命令 / 看板同一口径：环境变量优先，否则各读各的目录
        d = os.environ.get("IR_HUNTER_CONFIG_DIR") or mc.cfg_dir(None)
        cfg = mc.load_cfg(d)
        if not cfg:
            print("未配置模型。先跑：irhunter.exe config set "
                  "--provider <...> --model <...> --api-key <...>")
            print("（或启动看板，在「模型配置」里填；密钥只走 DPAPI / 环境变量 IR_MODEL_KEY）")
            return 2
        key = ""
        try:
            key = mc.load_key(d)
        except OSError:
            pass
        print("配置：%s" % os.path.join(d, mc.CFG_NAME))
        for k in ("provider", "base_url", "model", "temperature", "max_tokens", "timeout_s",
                  "fingerprint", "capabilities"):
            if k in cfg:
                print("  %-13s %s" % (k, cfg[k]))
        print("  %-13s %s" % ("api_key", mc.mask(key)))
        print("能力自检：irhunter.exe probe [--deep]   ← P1/P2 不过不得开工")
        return 0
    if a.cmd == "tools":
        # 列工具与权限类别（手册 §4 承诺过，之前漏实现）
        jail = core.Jail(pkg, paths.case_root_default())
        for t in core.build_tools(jail, jail.pkg, sys.executable).values():
            print("%-24s %-6s %s" % (t.name, t.kind, t.desc[:56]))
        return 0
    if a.cmd == "run":
        if not a.case or not a.task:
            print("用法：--case <目录> --task \"<任务>\"")
            return 2
        # 与 config 子命令 / 看板同一口径：环境变量优先，否则各读各的目录
        d = os.environ.get("IR_HUNTER_CONFIG_DIR") or mc.cfg_dir(None)
        cfg = mc.load_cfg(d)
        if not cfg:
            print("未配置模型，先跑：irhunter.exe config set "
                  "--provider <...> --model <...> --api-key <...>")
            return 2
        key = mc.load_key(d)
        perms = core.Perms(a.allow_write, a.allow_exec)
        ag = Agent(pkg, os.path.abspath(a.case), OpenAICompat(cfg, key), perms,
                   a.max_turns, auto_approve=a.yes, redact_mode=a.redact)
        r = ag.run(a.task)
        sub = r.get("submitted") or {}
        print("\n结果：ok=%s · %s · 轮次 %s · 工具调用 %d · 门禁再促 %d"
              % (r.get("ok"), r.get("reason"), r.get("turn"), ag.tool_calls, ag.nudges))
        if sub:
            print("门禁：code=%s · %s" % (sub.get("code"), sub.get("reason")))
            print("统计：%s" % json.dumps(sub.get("stats"), ensure_ascii=False))
        print("工作区：%s" % ag.jail.work)
        print("脱敏：%s（%s 档 · 仅在内存映射）" % (ag.redactor.report(), a.redact))
        return 0 if r.get("ok") else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
