#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
launch.py — 独立版唯一入口（打包后即 irhunter.exe）

行为
----
  无参数          → 起本地看板并自动打开浏览器（双击即用）
  ui [参数]        → 起本地看板
  其余子命令       → 交给 ir_agent（run / tools / doctor / selftest / prompt）

★ 打包态：资源（知识 + 脚本）在 <_MEIPASS>/ir-kit-work，由 paths.pkg_root() 统一解析。
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# 开发态：配置层 / 工具层 / 门禁在兄弟目录（打包态是平铺同目录，目录不存在则跳过）。
# ★ 实测：漏了这段，`irhunter.exe config show` 直接 ModuleNotFoundError: model_config ——
#   入口看起来「接好了」，一跑就废。
for _sub in ("mcp_proto", "gate_proto", "modelcfg_proto"):
    _p = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), _sub)
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)

import paths  # noqa: E402


def _force_utf8_io() -> None:
    """中文 Windows 控制台默认 GBK，工具描述里的 ⇒ / ★ 等字符会让 print 崩掉。

    ★ 实测（打包后）：`irhunter.exe tools` 打印到第 23 行时抛
      UnicodeEncodeError: 'gbk' codec can't encode character '\\u21d2'
      表现为「工具少了一个」+ rc=1，极易误判成打包丢模块。
    统一改为 UTF-8 + replace，宁可显示为 ? 也不许崩。
    """
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def main() -> int:
    _force_utf8_io()
    args = sys.argv[1:]
    if not args:
        import ir_ui
        sys.argv = [sys.argv[0], "--cases-root", paths.case_root_default(), "--open"]
        return ir_ui.main()
    if args[0] in ("ui", "webui"):
        import ir_ui
        rest = args[1:] or ["--cases-root", paths.case_root_default(), "--open"]
        sys.argv = [sys.argv[0]] + rest
        return ir_ui.main()
    if args[0] in ("config", "model", "probe"):
        # ★ 2026-12-07 实机发现：打包后 exe 里根本没有配置模型的入口 ——
        #   model_config 的 set/probe 只存在于模块里，既不是子命令、也没随包发文件，
        #   于是「三步跑起来」在发布包里走不通（用户无法自助填 API）。
        #   这里把配置层整体接出来：
        #     irhunter.exe config set --provider deepseek --model deepseek-chat --api-key sk-xxx
        #     irhunter.exe config show / test / probe / clear / selftest
        #     irhunter.exe probe [--deep]        （简写）
        import model_config
        sub = list(args[1:])
        if args[0] == "probe":
            sub = ["probe"] + sub
        else:
            known = ("set", "show", "test", "probe", "clear", "selftest")
            if not sub or sub[0].startswith("-"):
                sub = ["show"] + sub                    # 光敲 config 等价于「看配置」
            elif sub[0] not in known:
                sys.stderr.write("未知配置子命令：%s\n可选：%s\n"
                                 % (sub[0], " / ".join(known)))
                return 4
        env_dir = os.environ.get("IR_HUNTER_CONFIG_DIR")
        if env_dir and "--config-dir" not in sub:
            sub = ["--config-dir", env_dir] + sub       # 冒烟/多套配置用，命令行优先
        sys.argv = [sys.argv[0]] + sub
        return model_config.main()
    import ir_agent
    sys.argv = [sys.argv[0]] + args
    return ir_agent.main()


if __name__ == "__main__":
    sys.exit(main())
