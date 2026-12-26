# 使用前提条件（Prerequisites）· 缺什么、影响哪条能力、怎么补

> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分。
> **授权范围**：允许个人学习及所在组织的内部应急响应使用；**禁止**整体或部分复制后重新发布、转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。

★ **本文件的机器可判版本**是 `scripts/env_probe.py`。本文解释「为什么需要」，
该脚本回答「我这台机器现在到底缺什么」。**两者冲突时以脚本输出为准**（它读的是真实环境）。

---

## 零、最短结论（先看这三条）

1. **只要有 Python 3.8+，包内的判据检索、现场路由、报告生成、全部门禁就能跑。**
   不需要联网、不需要 pip、不需要 Docker、不需要装任何第三方库。
2. **要上机取证**，另需目标机侧的条件（shell / PowerShell / SSH），按第三节场景清单准备。
3. **要做内存镜像结构化分析 / 符号表 / YARA / aarch64 链**，需要**离线工具包**——
   它**不随包分发**，必须提前在有网的准备机上自建，见 `ir-kit-bootstrap.md`。

---

## 一、六层依赖模型

| 层 | 内容 | 缺了会怎样 | 判定档位 |
|:--:|:--|:--|:--|
| **L0** | 包内文本资产（判据 / 模板 / 手册） | 什么都不会发生——纯阅读不受任何限制 | — |
| **L1** | **Python 3.8+** + 标准库 | 所有 `.py` 直接 SyntaxError，检索、路由、报告、门禁全停 | **REQUIRED** |
| **L2** | 第三方库（pyevtx / paramiko / yara） | 对应**单条能力**降级，主流程仍可走 | RECOMMENDED / OPTIONAL |
| **L3** | 外部命令（bash / ssh / PowerShell / tshark / ntfs-3g …） | 对应取证面降级（详见第二节） | RECOMMENDED / OPTIONAL |
| **L4** | 宿主 agent 能力（命令执行 / 文件读写 / 可选 docx 技能） | 没有命令执行 = 只能用文本结论；没有 docx 技能**不影响**出 Word | OPTIONAL |
| **L5** | 离线工具包 ir-kit v24+ | 内存结构化分析 / 符号表 / YARA / aarch64 全链不可用 | OPTIONAL（但要用就必须自建） |

★ **L1 不满足 = 不能开工**；L2~L5 不满足 = **对应能力降级，必须在报告里标注「未覆盖」**。
把降级说成「不可用」、或把「没装」说成「环境不支持」，都是失真。

---

## 二、逐项清单（ID 与 `env_probe.py` 输出一致）

### 2.1 运行时（REQUIRED）

| ID | 项 | 要求 | 缺了影响 | 怎么补 |
|:--|:--|:--|:--|:--|
| `PY-VER` | Python | **≥ 3.8**（推荐 3.10~3.12） | 全部 `.py`（检索 / 路由 / 报告 / 门禁） | 装 Python；或直接用离线工具包自带的 `py-runtime` |
| `STD-*` | 标准库 zipfile / xml / sqlite3 / json / hashlib | 齐全 | docx 读写、事件 XML、证据哈希 | 重装 Python（多为裁剪版运行时缺库） |
| `ENC-UTF8` | 控制台 UTF-8 | 建议 | 中文判据在 GBK 控制台乱码 | `set PYTHONIOENCODING=utf-8` 或 `chcp 65001` |

### 2.2 第三方库（按能力，非必需）

| ID | 库 | 档位 | 支撑的能力 | 缺了的替代路径 |
|:--|:--|:--:|:--|:--|
| `MOD-EVTX` | `pyevtx`（`import Evtx`） | RECOMMENDED | `evtx_query.py` 离线解析 `.evtx` | Windows 上机用 `Get-WinEvent`；或 `ir_evtlog_collect.ps1` 采集后拿回分析机 |
| `MOD-PARAMIKO` | `paramiko` | RECOMMENDED | `ir_remote_run.py` 远程批量执行 | 手工 `ssh` 逐台执行 |
| `MOD-YARA` | `yara-python` | OPTIONAL | 工具包内 `yarascan` | ★ 缺了会让 `yarascan` **静默返回 0 命中**——不是没恶意，是没在扫 |
| `MOD-DOCX` | `python-docx` | OPTIONAL | 高级排版（可选） | **不需要**：本包自带纯标准库 `report_to_docx.py` |

### 2.3 外部命令（按取证面）

| ID | 命令 | 档位 | 支撑的能力 | 缺了的替代 |
|:--|:--|:--:|:--|:--|
| `CMD-BASH` | bash | RECOMMENDED | `01-triage.sh` / KYSEC / LinIR 等 shell 脚本 | Windows 用 Git Bash 或 WSL |
| `CMD-SHA256SUM` | sha256sum | RECOMMENDED | 证据链哈希 / MANIFEST 校验 | `certutil -hashfile <f> SHA256` |
| `CMD-TAR` | tar | RECOMMENDED | 证据打包 / 工具箱解包 | Windows 自带 bsdtar |
| `CMD-SSH` | ssh | RECOMMENDED | 远程取证与摆渡 | Windows 自带 OpenSSH 客户端 |
| `CMD-POWERSHELL` | powershell | RECOMMENDED | 全部 `.ps1`（Windows 采集 / 处置） | Linux 上装 `pwsh`，或改用对应的 `.py` 脚本 |
| `CMD-FILE` `CMD-READELF` | file / readelf | OPTIONAL | 静态性判据（`INTERP=0`）、busybox 校验 | 无原生替代，可 `ldd` + 人工核对 |
| `CMD-STRINGS` | strings | OPTIONAL | 样本轻量分诊 | 手工 hexdump |
| `CMD-TSHARK` | tshark | OPTIONAL | PCAP 回溯（含 TLS SNI / JA3） | ★ 缺了**流量侧结论只能标「未覆盖」**，不得用主机日志凑 |
| `CMD-QEMU-NBD` `CMD-NTFS-3G` `CMD-HIVEXSH` | qemu-nbd / ntfs-3g / hivexsh | OPTIONAL | 离线挂载 Windows 磁盘、解析注册表 hive | 改用取证工作站上的同类工具 |
| `CMD-KUBECTL` `CMD-DOCKER` | kubectl / docker | OPTIONAL | K8s / 容器运行时侧取证 | 直接读节点本地文件（`/var/lib/kubelet` 等） |
| `CMD-RSVG-CONVERT` | rsvg-convert / inkscape / magick | OPTIONAL | SVG → 位图（旧版 Word 显示更稳） | ★ 缺了仍会嵌 SVG（Word 2019+/365、WPS 可显示），但会显式告警 |

### 2.4 包内资产

| ID | 项 | 档位 | 说明 |
|:--|:--|:--:|:--|
| `PKG-LINIR` | `bin/linir` | RECOMMENDED | 全包唯一可执行二进制（静态分诊）。**仅 L3 完整档携带**；L2 文档档没有 |
| `PKG-BUSYBOX` | `bin/busybox` | OPTIONAL | **不随包**（GPLv2 + 分发规则）。缺了 `01-triage.sh` 只失去「防 ps/netstat 被 rootkit 替换」的交叉验证通道，**采集仍完整**。★ 必须放 `<包根>/bin/busybox`，放 `/usr/bin/` **无效** |
| `PKG-ASSETS` | scripts / references / templates | REQUIRED | 缺件说明解压不完整，或拿到的是 L1/L2 档 |

### 2.5 报告交付

| ID | 项 | 档位 | 说明 |
|:--|:--|:--:|:--|
| `RPT-DOCX` | `scripts/report_to_docx.py` | REQUIRED | Markdown → Word 的唯一生成器（纯标准库） |
| `RPT-GATE` | `scripts/report_gate.py` | REQUIRED | 交付门禁；G-11/G-12 专门查 docx 里的图与图源 |
| `RPT-SVG2PNG` | SVG 转换器 | OPTIONAL | 缺了按 SVG 原样嵌入 + 显式告警 |
| `RPT-PDF` | soffice / libreoffice | OPTIONAL | 客户要 PDF 时用；缺了先交 docx |

### 2.6 宿主 agent 能力

| ID | 项 | 档位 | 说明 |
|:--|:--|:--:|:--|
| `HOST-*` | 宿主技能环境 | OPTIONAL | 有 docx/office 类技能可做高级排版；**没有也不影响**——用 `report_to_docx.py` |
| `HOST-UNKNOWN` | 未识别的宿主 | OPTIONAL | 正常形态（非 WorkBuddy 系）。按纯 Python 环境处理 |

### 2.7 离线工具包

| ID | 项 | 档位 | 说明 |
|:--|:--|:--:|:--|
| `KIT-BODY` | ir-kit v24+ | OPTIONAL | 内存结构化分析 / 符号表 / YARA / aarch64。**不随包**，需在有网准备机上自建 |

> ★ **最容易翻车的一点**：工具包**必须在取证之前备好**。
> 符号表生成要拉 GB 级调试符号，断网当天再做已经来不及。

---

## 三、按场景的最小集合

| 场景 | 必需（缺了做不了） | 建议（缺了降级） |
|:--|:--|:--|
| **只出报告 / 只做分析**（已有证据） | Python 3.8+ | 无 |
| **Linux 主机现场取证** | Python 3.8+ / bash / root 或 sudo | busybox（交叉验证）、sha256sum、tar |
| **Windows 主机取证** | Python 3.8+ / PowerShell / 管理员权限 | pyevtx、.NET 事件日志读取权限 |
| **断网离线取证** | Python 3.8+ / bash / **离线工具包** | busybox、AVML、Volatility 3、ISF 符号表 |
| **K8s / 容器取证** | Python 3.8+ / root / kubectl（建议） | docker CLI、etcdctl |
| **流量侧取证** | Python 3.8+ / tshark | 完整 PCAP（不是会话摘要） |
| **离线读 Windows 磁盘** | Python 3.8+ / qemu-nbd / ntfs-3g / hivexsh | 取证工作站 |
| **交付 Word 报告** | Python 3.8+（`report_to_docx.py` 纯标准库） | rsvg-convert（SVG 转位图）、soffice（转 PDF） |

---

## 四、怎么装（按需，别全装）

```bash
# Python 侧（只在需要对应能力时装；报告生成不需要任何第三方库）
pip install pyevtx            # Windows 事件日志离线解析
pip install paramiko          # 远程批量执行
pip install cairosvg          # SVG 转 PNG（报告用，可选）

# Linux 取证常用（Debian / Ubuntu 系）
apt-get install -y binutils file tshark qemu-utils ntfs-3g libhivex-bin

# 内网/受限网络：按本单位代理或镜像源配置，例如
pip install -i <内网 PyPI 镜像> pyevtx
```

★ **装了不等于能用**：装完必须回跑 `python scripts/env_probe.py` 复核，
以**脚本读到的真实环境**为准，不以「pip 说 Successfully installed」为准。

---

## 五、七个常见误判（都实测踩过）

| # | 现象 | 真因 | 正确判断 |
|:--:|:--|:--|:--|
| 1 | `pip install` 显示成功，`import` 仍失败 | 装到了另一个 Python 解释器（多版本共存） | 用 `python -c "import sys; print(sys.executable)"` 核对解释器路径 |
| 2 | 命令「找不到」但明明装了 | PATH 未生效 / 装在用户目录 | 用绝对路径试一次；Windows 检查是否只在管理员 shell 可见 |
| 3 | `magick`/`convert` 判定为「有」 | ★ Windows 自带的 `convert.exe` 是**NTFS 卷转换工具**，与 ImageMagick 同名 | 只认 `magick -version` 输出含 `ImageMagick` |
| 4 | `ssh --version` 报 `unknown option` | OpenSSH 只支持 `-V` | 版本探测用 `ssh -V`（输出在 stderr） |
| 5 | 离线工具包「跑不起来」 | 放在 `/tmp`（tmpfs）或丢了可执行位 | 放 `/opt/ir-kit`，`chmod -R 755`，再跑 `00-kit-verify.sh` |
| 6 | YARA「0 命中」当成「没有恶意文件」 | 引擎/规则未加载 | 先用 `rules/selftest.yar` 的 known-positive 标定，命中不了就是没在扫 |
| 7 | **zip 里带 0755，Linux 解压后仍 `Permission denied (126)`** | ★ `python3 -m zipfile -e` / Windows→Linux 拷贝**不恢复 Unix mode**；v2.10.90 在 WSL2 ext4 实测 `bin/linir` 与全部 `.sh` 落成 644，而当时 12/12 冒烟与 `env_probe` 全绿（只跑 `.py`、只查存在性，没判 X_OK） | 落包后 `chmod +x bin/linir scripts/*.sh`；`PKG-EXECBIT`（REQUIRED）与 `SM-13` 会先拦住，按输出补齐 |

---

## 六、与其它文档的关系

| 文档 | 负责回答 |
|:--|:--|
| 本文件 `prerequisites.md` | **为什么**需要这些前提、缺了影响哪条能力 |
| `scripts/env_probe.py` | **这台机器现在**缺什么（机器可判，唯一权威） |
| `AGENT_ONBOARDING.md` | agent 开工三步、能力地图、报告交付形态 |
| `ir-kit-bootstrap.md` | 离线工具包**怎么从零建出来** |
| `FIRST_RUN.md` | 客户侧解压后的最小自检路径 |
