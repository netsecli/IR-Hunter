# 进阶版能力增量对照（相对平台免费版 v1.58.0 / 线上进阶版 v2.9.105）

> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分。

> 本文件**不新增任何判据，也不是新实验结论** —— 它只是把「付费版到底多了什么」按域串成一张**可回查的索引**。
> 表里每个 `V-xxx` 都能在 `references/field-verified-baseline.md` 找到实测正文，每个 `Axxx` 都能在
> `references/capability-boundaries.md` 找到能力项，每个文件路径都在包内。
> 机器校验：`python scripts/edition_delta_check.py`（缺号 / 死引用退 1）。

## 一、计数对照（口径见第四节）

| 基线 | 版本 / 日期 | 判据 FV | 能力项 A | 索引 | 包内实体 |
|:--|:--|--:|--:|--:|--:|
| 平台免费版 | `v1.58.0` · 2026-10-15 | 约 400（V-39x 段） | — | — | 未归档 |
| 线上进阶版 | `v2.9.105` · 2026-11-03 | **800** | **292** | — | 未归档 |
| **当前进阶版** | `v2.10.130` | **1708** | **729** | **2437** | 见当版上传说明 |
| 保守实体基线 | 归档 `v1.52.0`（早于免费版） | — | — | — | **53 件** |

- 从 `v1.58.0` 到 `v2.10.106`，README 版本表逐版追加记录（历史行不回改，条数随发版增长）。
- 相对线上进阶版：判据 **800 → 1670**、能力项 **292 → 729**；相对平台免费版约为 **400 → 1670**。
- 包内实体 **53 件（v1.52.0 归档）→ 见当版上传说明「发件条目」**；目录构成为 `references/` / `scripts/` / `templates/` 三类，逐文件哈希见客户端准入材料。

## 二、按域对照（每行编号均可回查）

| 能力域 | 集中补齐版本 | 可回查判据（V 号） | 可回查能力项（A 号） | 包内交付物 |
|:--|:--|:--|:--|:--|
| **Windows 端点 / AD 域**：事件基线、AD CS、Kerberos、Prefetch 入口时间线、离线根 OCSP | `v1.61.0` 起大量补齐；`v2.10.80` 补 PKI/OCSP | `V-929` · `V-931` · `V-1232` · `V-1379` · `V-1380` · `V-1397` · `V-729` · `V-730` · `V-731` | `A293` · `A301` · `A300` · `A305` | `references/ad-forensics.md` · `scripts/12-ntfs-mft-scan.py` |
| **Linux / 麒麟 / 信创**：kysec、openEuler 多台次、auditd 证据链、采集器自身当被测对象 | `v2.9.128` ~ `v2.9.146` 连续补齐 | `V-876` · `V-880` · `V-884` · `V-889` · `V-897` · `V-907` · `V-913` · `V-920` · `V-924` | `A302` · `A306` · `A307` · `A308` · `A316` | `scripts/06-kysec-trust.sh` · `scripts/07-kysec-log.sh` · `scripts/08-linir-triage.sh` |
| **数据库集群（开源 + 国产化）**：MariaDB 主从复制、openGauss 跨机主备、两节点 CM 集群、审计文件轮转 | `v2.9.127` ~ `v2.9.200` | `V-550` · `V-551` · `V-558` · `V-941` · `V-1014` · `V-1017` · `V-1019` · `V-1028` · `V-1031` | `A307` · `A308` · `A309` · `A313` · `A320` | `references/database-forensics.md` |
| **Web / webshell / WAF**：图片马执行阶梯、nginx+php-fpm 差异、w3wp 父字段、WAF 误报与绕过 | `v2.9.111` ~ `v2.9.118`；`v2.10.80` | `V-318` · `V-319` · `V-320` · `V-1476` · `V-1570` | `A6` · `A21` · `A215` · `A301` · `A300` | `references/web-security-forensics.md` |
| **容器 / K8s**：cgroup v2 进程归属、静态 Pod 三种伪重启、apiserver 精确终止 | `v1.66.0` 起；`v2.10.x` 续 | `V-11` · `V-204` · `V-205` · `V-1318` · `V-1386` · `V-1422` · `V-1537` | `A168` · `A567` · `A568` · `A570` | `scripts/11-kcore-vs-lime.py` |
| **勒索 / 内存取证**：公开内存镜像定家族（双编码 + 多轴交叉）、解密路径与硬前置 | `v2.10.81` | `V-1586` · `V-1587` · `V-1588` | `A7` · `A728` · `A729` · `A730` | `references/ransomware-response.md` · `references/offline-ir-playbook.md` |
| **MQ / 消息集群**：RocketMQ controller 选主、Kafka 事务多副本、RabbitMQ 三族 | `v1.59.0` 起；`v2.10.79` 前收口 | `V-1210` · `V-1213` · `V-1217` · `V-1218` · `V-1238` · `V-1241` | `A521` · `A544` · `A551` · `A552` | `references/field-verified-baseline.md` |
| **交付 / 门禁 / 方法论**：零结果四道门、加固建议挂判据、现场话术路由、按需取用导航 | `v2.9.144` 起；`v2.10.84` ~ `v2.10.91` | `V-927` · `V-928` · `V-1211` · `V-1241` · `V-1364` · `V-1253` · `V-634` | `A1` · `A293` · `A294` · `A303` · `A315` | `scripts/advice_evidence_check.py` · `scripts/case_route.py` · `scripts/case_hitrate.py` · `scripts/judgment_search.py` · `templates/incident-report-template.md` · `references/case-realistic-phrases.tsv` · `references/known-limits.md` |

★ 每行的 V 号用 `python scripts/judgment_search.py "V-xxx"` 看 262 字节摘要，
再用 `grep -A 60 "^### V-xxx" references/field-verified-baseline.md` 取全文；
A 号用 `grep "^| Axxx " references/capability-boundaries.md` 取能力项。**不要整读这三个大文件**（见 `SKILL.md` 顶部取用导航）。

## 三、可回查的交付物（按类型，均在包内）

| 类型 | 代表文件 | 作用 |
|:--|:--|:--|
| 现场手册 | `references/ad-forensics.md` · `references/database-forensics.md` · `references/web-security-forensics.md` · `references/ransomware-response.md` · `references/offline-ir-playbook.md` | 按域的取证与处置顺序 |
| 上机采集 / 判读 | `scripts/01-triage.sh` · `scripts/06-kysec-trust.sh` · `scripts/12-ntfs-mft-scan.py` · `scripts/11-kcore-vs-lime.py` | 真实机器上跑过的采集与判读 |
| 检索与路由 | `scripts/case_route.py` · `scripts/judgment_search.py` · `scripts/case_hitrate.py` | 接报一句话 → 判据簇；按主题/编号取用 |
| 报告与闭环 | `templates/incident-report-template.md` · `templates/improvement-tracker-template.md` · `scripts/advice_evidence_check.py` · `scripts/improvement_ledger_check.py` | 每条建议挂实测依据、改进台账 |
| 边界与方法论 | `references/known-limits.md` · `references/true-positive-recall-kernel7.md` · `references/symptom-index.tsv` | 24 条边界、真阳性召回方法、116 个症状入口 |

## 四、数据来源与边界（如实登记）

1. **平台免费版 `v1.58.0` 的实体包未归档**：本地 `_release/archive/` 的 v1.x 归档到 `v1.52.0` 即中断，
   之后跳到 1.9x 段。⇒ **本表未做「免费版 vs 进阶版」逐文件差异比对**，也不声称做过。
2. 免费侧的保守实体基线取归档 `v1.52.0`（**53 件**，早于免费版）；版本与计数取自仓库 `README.md` 版本表
   （`v2.9.105` 行明确写「FV 800→800 / 表 A 292→292」）。
3. **368 是版本记录数（迭代次数），不是新增能力数**，不要当成能力计数向外引用。
4. 当前侧计数（FV 1587 / A 725 / 索引 2312 / 发件条目数）以**包内产物实算**为准；
   `references/` / `scripts/` / `templates/` 逐文件数以当版上传说明与准入材料为准（不写死数字，避免每版漂移）。
5. 表中所有 `V-xxx` / `Axxx` / 文件路径由 `scripts/edition_delta_check.py` 逐条机器校验，
   缺号或死引用退 1。本表自身不含任何新实验、新结论、新判据。
6. 「判据均经真机实测」指**已收录判据都实测过**，不等于全场景覆盖；
   未覆盖部分见 `references/known-limits.md` 的 24 条边界。

## 五、给客户 / 平台审核的最短核对路径

```
python scripts/edition_delta_check.py          # 本表编号与文件是否全部真实（退 0 = 通过）
python scripts/judgment_search.py "V-1014"     # 看一条判据摘要
grep -A 60 "^### V-1014" references/field-verified-baseline.md   # 看实测环境、日期、结论
grep "^| A7 " references/capability-boundaries.md                 # 看对应能力项
```

三步即可把「覆盖国产化数据库集群」「每条建议都有实测数据可查」这类表述，落回具体某次真机实测。
