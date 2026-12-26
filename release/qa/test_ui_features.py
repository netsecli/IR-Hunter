#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""UI 功能标记门禁 —— 防「整文件替换丢功能」。

背景（2026-12-14 实测事故）：v1.5.3 把 app/ui.html 整体换成更早副本，
一次丢了四步向导合并、凭据管理、独立排查页、运行结果卡、模型自检结论、
审计对象列、排序方向修正、停止排查按钮 —— 而原有门禁只校验「文件:符号存在」，
不看页面里这些功能标记，于是全部没挡住。

用法：
  python3 release/qa/test_ui_features.py                       # 抓 http://127.0.0.1:8083/
  python3 release/qa/test_ui_features.py --base http://host:port
  python3 release/qa/test_ui_features.py --file app/ui.html    # 离线校验文件
退出码：0 全过；1 有任何缺失。
"""
import argparse
import sys
import urllib.request

# (说明, 标记, 最少出现次数)  —— 每一条都对应一个曾经被整块吞掉的功能
MANIFEST = [
    ("四步向导（新建/续查合并）", "wzStep", 4),
    ("向导模式切换（新建 / 续查）", "wzMode", 1),
    ("向导步骤：产出与授权", "产出与授权", 1),
    ("向导步骤：确认启动", "确认启动", 1),
    ("凭据管理（系统页入口）", "凭据管理", 2),
    ("凭据管理页面容器", 'id="sys-targets"', 1),
    ("凭据表格", "tgBody", 1),
    ("独立排查页 #v-run", "v-run", 1),
    ("运行结果卡（失败归因）", "renderRunResult", 1),
    ("停止本次排查", "run/stop", 1),
    ("模型自检一句话结论", "可以正常排查", 1),
    ("审计对象列（登录显示 —）", "indexOf('auth.')", 1),
    ("案件排序方向修正", "va - vb", 1),
    ("报告列表状态筛选", "reportStatusFilter", 1),
    ("攻击链路空态", "chainEmpty", 1),
    ("告警→案件闭环", "alert-case-link", 1),
    ("证据包导出按钮", "btnExportCase", 1),
    # v1.5.17 ④ 证据面覆盖看板：16 个关注面逐面三态 + 缺口红标（数据来自 /api/case 的 faces）
    ("证据面覆盖看板容器", "covFaces", 2),
    ("应急响应覆盖面标题", "应急响应覆盖面", 1),
    ("覆盖缺口红标样式", "cov-faces .fb.gap", 1),
    # v1.5.23 研判明细：结构化攻击时间线（v1.5.25：旧单案概览块已删，不再有 ovEvidBody 卡）
    ("攻击时间线事件渲染", "tl.eventCount", 1),
    ("攻击时间线结构化条目", "tl-attack", 1),
    # v1.5.24 研判报告（网页六章结构，与 Word 报告同源）
    ("研判报告页签（六章）", "tab.report", 1),
    ("研判报告渲染函数", "renderReportModel", 1),
    ("本次运行工具顺序渲染", "renderToolOrder", 1),
    # v1.5.25 证据面覆盖：外层容器不再当网格（否则进度条与卡片网格并排 → 卡片竖排）
    ("覆盖看板内层卡片网格", '<div class="cov-faces">', 1),
    # v1.5.26 研判明细：默认案件简报 + 空态最近案件 + 研判报内嵌链路图
    ("案件简报页签", "tab.brief", 1),
    ("案件简报渲染函数", "renderBrief", 1),
    ("空态最近案件列表", "emptyCases", 1),
    ("研判报内嵌链路图", "rpt-img", 1),
    # v1.5.27 简报改版：结论小标题、关键数字块、chip 底色
    ("简报一句话结论", "brief.verdictLabel", 1),
    ("简报关键数字块", "bf-tile", 1),
    ("chip 主题底色", "background:var(--panel2);color:var(--sub)}", 1),
    # v1.5.28 附件清单预览/下载 + 空态搜索 + 简报链路图按钮
    ("附件清单可预览", "rpt-file-preview", 1),
    ("空态最近案件搜索框", "emptyCaseSearch", 1),
    # v1.5.29：简报数字块/查看全部跳到研判报告对应章节（底部重复按钮已删）
    ("简报章节跳转函数", "jumpReport(", 1),
    ("简报查看全部链接", "rpt-jump", 1),
    ("研判报告章节锚点", "rpt-ch-", 1),
    # v1.5.30 报告版本对比
    ("报告版本对比按钮", "btnReportDiff", 1),
    ("报告版本对比弹窗", "reportDiffModal", 1),
    ("报告版本差异渲染", "runReportDiff", 1),
    # v1.5.31 研判明细信息架构收敛：顶栏收直 + 案件详情改名「运行与交付检验」+ 证据面覆盖搬进简报默认页
    ("折叠区改名：运行与交付检验", "运行与交付检验", 2),
    ("简报默认页证据面覆盖卡", 'id="briefFacesCard"', 1),
    ("覆盖账本折入覆盖面卡", "覆盖账本", 1),
    ("流转下拉不再独占整行", "width:104px;flex:none", 1),
    # v1.5.32 研判明细首屏：自动化是否完成 → 应急响应覆盖面 → 应急响应简报
    ("自动化状态卡", 'id="autoCard"', 1),
    ("自动化状态渲染函数", "renderAutoStatus", 2),
    ("覆盖账本并入覆盖面卡", 'id="covLedger"', 1),
    ("自动化 8 阶段短标签", "astep", 2),
    # v1.5.33 告警页「一键发起调查」
    ("告警一键发起调查按钮", "data-investigate", 1),
    ("告警一键发起调查函数", "investigateAlert(", 1),
    ("告警一键发起调查接口", "/investigate", 1),
    ("告警一键发起调查文案", "一键发起调查", 1),
    # v1.5.34 UI 美化：纯样式精修层存在
    ("v1.5.34 视觉精修样式", "v1.5.34 视觉精修", 1),
    # v1.5.35 研判报告阅读优化：章节目录/章节卡/结论卡/引用徽标/统一表格
    ("研判报告章节目录", "rpt-toc-i", 1),
    ("研判报告章节头", "rpt-ch-hd", 1),
    ("研判报告结论卡", "rpt-find", 1),
    ("研判报告引用徽标", "rpt-cite", 1),
    ("研判报告统一表格", "rpt-tbl", 1),
    # v1.5.36 研判报告：目录吸顶滚动高亮 + 引用徽标可点跳转
    ("研判报告目录吸顶高亮", "rptTocSpy", 1),
    ("研判报告引用可点按钮", 'class="rpt-cite" data-seq=', 1),
    ("研判报告引用容器", "rpt-cites", 1),
    # v1.5.46 UI 视觉升级（纯样式覆盖层）
    ("v1.5.46 UI 视觉升级样式", "v1.5.46 UI 视觉升级", 1),
    ("v1.5.46 分段页签样式", ".tabs .tab.on{", 1),
    ("v1.5.46 网格背景层", "body::before{", 1),
    # v1.5.47 重设计：案卷/取证台视觉世界（保留上面三条 v1.5.46 断言＝证明旧层未被删干净导致的
    # 结构仍在，同时用下面六条钉住新世界的可测特征；断言只增不减）
    ("v1.5.47 案卷/取证台视觉世界", "案卷 / 取证台", 1),
    ("v1.5.47 工作台 KPI 单行 5 等分", "grid-template-columns:repeat(5,minmax(0,1fr))", 1),
    ("v1.5.47 页签单行轨道", ".tab.on{color:var(--text);border-bottom-color:var(--accent)", 1),
    ("v1.5.47 覆盖率改分栏清单", "#covFaces > *{", 1),
    ("v1.5.47 侧栏收窄 206px", "grid-template-columns:206px 1fr", 1),
    ("v1.5.47 主按钮墨色实心（去渐变）", "background:var(--ink)!important; border-color:transparent!important", 1),
    # v1.5.49 深空蓝视觉层（Chief 接手重做；只增不减）
    ("v1.5.49 深空蓝视觉层", "v1.5.49 「深空蓝」视觉层", 1),
    ("v1.5.49 冷蓝强调色", "--accent:#4aa8ff", 1),
    ("v1.5.49 深空渐变背景", "rgba(54,132,255,.22)", 1),
    ("v1.5.49 KPI 发光数字", "text-shadow:0 0 26px rgba(86,150,255,.35)", 1),
    ("v1.5.49 图表标签槽宽截断", "_labMax", 1),
    ("v1.5.49 图表冷色状态盘", "report:'#3ec6ff'", 1),
    ("v1.5.49 窗口变化重绘工作台", "__dashRz", 1),
    # v1.5.50 工作台视觉升级（WorkBuddy 语汇 + 真数据）
    ("v1.5.50 KPI 图标/序号", "wb-kpi-ic", 1),
    ("v1.5.50 柱图刻度网格", "dash-bar-tick", 1),
    ("v1.5.50 图例比例条", "lgbar", 1),
    ("v1.5.50 eyebrow 小标", "wb-eyebrow", 1),
    # v1.5.51 对齐 WorkBuddy 观感
    ("v1.5.51 KPI 迷你曲线", "wb-spark", 1),
    ("v1.5.51 KPI 比例条", "wb-kpi-bar", 1),
    ("v1.5.51 卡头标签", "wb-chip", 1),
    ("v1.5.51 同步时钟", "wbSync", 1),
    # v1.5.52 「科技蓝」全站视觉层（对齐 WorkBuddy ir-hunter-v2；只增不减）
    ("v1.5.52 科技蓝全站视觉层", "v1.5.52 「科技蓝」全站视觉层", 1),
    ("v1.5.52 深蓝底令牌", "--bg:#030a1c", 1),
    ("v1.5.52 电光蓝主按钮渐变", "#3b82f6 0%,#2563eb 55%,#1d4ed8 100%", 1),
    ("v1.5.52 全站 eyebrow 行", 'data-i18n="eb.', 12),
    ("v1.5.52 工作台按钮 i18n", "work.btnRefresh", 3),
    # v1.5.53 反馈修复（顶部留白 / 卡片顶线 / 环形图对齐蓝色稿 / 柱图满宽 / 趋势图整数刻度）
    ("v1.5.53 反馈修复层", "v1.5.53 反馈修复", 1),
    ("v1.5.53 卡片顶线移除", ".card::before,.dashcard::before,.casecard::before,.dashkpis .kpi::before", 1),
    ("v1.5.53 竖排环形图例", "wb-lg-row", 3),
    ("v1.5.53 环形图虚线轨道", "wb-pie-orbit", 3),
    ("v1.5.53 柱图撑满容器", "const iw = Math.max(280, Math.round(_cw));", 1),
    ("v1.5.53 趋势图整数刻度", "const tickTop = maxN <= 0 ? 1 :", 1),
    # v1.5.54 反馈修复②（研判明细排版 / 首页数字下钻清残留）
    ("v1.5.54 反馈修复②层", "v1.5.54 反馈修复②", 1),
    ("v1.5.54 简报解除阅读宽度限制", "#briefBody{max-width:none !important}", 1),
    ("v1.5.54 简报两栏结论+指标", "bf-vgrid", 2),
    ("v1.5.54 简报三栏分区", "bf-grid", 2),
    ("v1.5.54 下钻统一入口", "function dashGoCases(p)", 1),
    ("v1.5.54 柱图下钻统一入口", "dashGoCases({ q: id })", 1),
    # v1.5.55 反馈修复③（页签徽标残点 / 简报字号统一 / 应急响应覆盖面重做）
    ("v1.5.55 反馈修复③层", "v1.5.55 反馈修复③", 1),
    ("v1.5.55 屏蔽徽标残留圆点", ".badge::after{display:none !important;content:none !important}", 1),
    ("v1.5.55 覆盖面圆点标记", "fb-dot", 2),
    ("v1.5.55 覆盖面已读绿", ".fb.st-read{--fbc:#34d399", 1),
    ("v1.5.55 覆盖面进度头", ".cov-head-row{", 1),
    ("v1.5.55 简报行标签样式", "#briefBody .bf-rowchip{flex:none;margin-top:1px}", 1),
    # v1.5.56 窄屏响应式接管（≤900 侧栏顶部横导航，修 390 溢出 111px）
    ("v1.5.56 窄屏响应式接管", "v1.5.56 窄屏响应式接管", 1),
    ("v1.5.56 窄屏顶部横导航", ".app{grid-template-columns:1fr !important}", 1),
    # v1.5.57 五项收口
    ("v1.5.57 汉堡抽屉按钮", "wbNavToggle", 1),
    ("v1.5.57 抽屉遮罩", "wb-nav-mask", 1),
    ("v1.5.57 覆盖率宽屏 4 列", "repeat(4,minmax(0,1fr))", 1),
    # v1.5.58 起口径变更：390 不再隐藏列，改为卡片式保留全部列信息（原「390 表格隐藏列」断言按新口径替换）
    # v1.5.58 权限页不再白屏 / 角色差异 / 抽屉手风琴 / 表格卡片式 / 占位符 i18n
    ("v1.5.58 用户页权限说明容器", "userPermDenied", 3),
    ("v1.5.58 审计页权限说明容器", "auditPermDenied", 3),
    ("v1.5.58 我的权限卡", "myPermCard", 2),
    ("v1.5.58 权限说明文案", "perm.deniedTitle", 3),
    ("v1.5.58 分析师无新建权限提示", "perm.noCreateHint", 3),
    ("v1.5.58 抽屉手风琴", "drawerAccordion", 2),
    ("v1.5.58 390 表格卡片式(保留列)", 'data-label-key="intel.thFirstCase"', 1),
    ("v1.5.58 卡片式单元格标签", "td::before", 1),
    ("v1.5.58 汉堡按钮 i18n", 'data-i18n-aria="nav.menu"', 1),
    ("v1.5.58 占位符 i18n", 'data-i18n-ph="runbar.injectPh"', 1),
    ("v1.5.57 简报全部发现", "(b.findings || []).map(parseFinding)", 1),
    ("v1.5.57 凭据表头 i18n", 'data-i18n="tgt.thOs"', 1),
    # v1.5.59 登录图形验证码 / 创建用户确认口令 / 改角色弹窗（中文角色名）/ 新建可选管理员
    ("v1.5.59 登录验证码输入框", 'id="loginCaptcha"', 1),
    ("v1.5.59 登录验证码图片按钮", 'id="loginCaptchaBtn"', 1),
    ("v1.5.59 登录验证码加载函数", "loadCaptcha", 4),
    ("v1.5.59 创建用户确认口令框", 'id="nuPass2"', 1),
    ("v1.5.59 改角色弹窗", 'id="roleModal"', 1),
    ("v1.5.59 改角色弹窗保存", "function saveRoleModal", 1),
    ("v1.5.59 新建角色含管理员", "ROLE_OPTS.map(r =>", 1),
    ("v1.5.59 口令不一致提示", "user.pwMismatch", 3),
    # v1.6.0 正式版：语言切换后动态 t() 文案刷新（版本号/配置落点/角色名）+ 模型说明混合中文
    ("v1.6.0 切语言刷新版本号", "if(typeof loadVersion === 'function') loadVersion();", 1),
    ("v1.6.0 切语言刷新配置落点", "if(typeof loadConfig === 'function') loadConfig();", 1),
    ("v1.6.0 版本监听 title i18n", "ver.listenShared", 3),
    ("v1.6.0 用户面板角色名 i18n", "(typeof roleText === 'function') ? roleText()", 1),
    ("v1.6.0 模型说明混合语言已修", "Bring-your-own API key (BYOK)", 1),
    # v1.6.3 通用窄屏表格卡片化（剩余密集表）+ 英文态时间线筛选框铺满
    ("v1.6.3 通用窄屏表格卡片 CSS", "#appMain table[data-mcard]", 4),
    ("v1.6.3 通用表头写标签函数", "labelMobileTables", 2),
    ("v1.6.3 表格标签观察器", "MutationObserver(sched)", 1),
    ("v1.6.3 时间线筛选框窄屏铺满", "#timelineFilter{width:100% !important", 1),
    # v1.6.4 390 浅色主题实测：可读性收口 + 覆盖账本换行
    ("v1.6.4 浅色报告关键发现底", "html[data-theme=light] .rpt-find{background:#f8fbff !important", 1),
    ("v1.6.4 浅色面包屑可读", "html[data-theme=light] .crumb-cur{color:#0b2242 !important}", 1),
    ("v1.6.4 浅色章节号可读", "html[data-theme=light] .rpt-chnum{background:#e8f1fe !important", 1),
    ("v1.6.4 浅色三表卡片底", "html[data-theme=light] #intelPanelIoc table tr", 1),
    ("v1.6.4 覆盖账本窄屏换行", "#coverage .cov .ds{flex:1 1 100%;overflow-wrap:anywhere", 1),
    ("v1.6.4 浅色活动页签徽标可读", "html[data-theme=light] #analyzeTabs .tab.on .badge", 1),
    ("v1.6.4 浅色仪表盘卡头可读", "html[data-theme=light] .dashcard-hd{color:#345273 !important}", 1),
    ("v1.6.4 浅色目标机提示可读", "html[data-theme=light] .tgt-hint.warn{color:#7a4a00 !important}", 1),
    ("v1.6.4 简报结论长串换行", "#briefBody .bf-verdict-txt{overflow-wrap:anywhere}", 1),
    ("v1.6.4 搜索提示不截断", "搜索：ID / 名称 / 现场情况匹配", 2),
    ("v1.6.4 浅色流程步骤可读", "html[data-theme=light] .flowstep .nm{color:#33567f !important}", 1),
    ("v1.6.4 浅色趋势切换可读", "html[data-theme=light] .dashcard-hd .right .btn.ghost.on{background:#dfecfe", 1),
    ("v1.6.4 浅色引用徽标可读", "html[data-theme=light] .rpt-cite{background:#eef5ff", 1),
    ("v1.6.4 浅色结论正文可读", "html[data-theme=light] .claim .t{color:#0b2242 !important}", 1),
    # v1.6.5 案件简报：字号并回主题字阶 / 三态 chip 可点、三色 / 三数字块分色 / 结论状态筛选
    ("v1.6.5 简报字号对齐主题", "#briefBody .bf-verdict-txt{font-size:var(--fs-body) !important", 1),
    ("v1.6.5 三态结论 chip 可点", "class=\"chip bf-state-chip ${cls}\" data-claim-state=\"${state}\"", 1),
    ("v1.6.5 三态语义色", "html .chip.c-warn{color:var(--warn) !important", 1),
    ("v1.6.5 三数字块分色", ".bf-tile.bf-t-advice{--bf-tile:var(--warn)}", 1),
    ("v1.6.5 结论状态筛选容器", 'id="claimsFilter"', 1),
    ("v1.6.5 结论状态筛选按钮", "data-claim-filter=", 1),
    ("v1.6.5 三态跳转函数", "function jumpClaims(state){", 1),
    # v1.6.6 颜色语义统一 + 审批页内弹窗 + 一句话结论全文
    ("v1.6.6 管理成员按钮着色", "#btnEditMembers{border-color:var(--accent) !important", 1),
    ("v1.6.6 高危审批按钮着色", "#btnRequestApproval{border-color:var(--warn) !important", 1),
    ("v1.6.6 审批页内弹窗容器", 'id="approvalModal"', 1),
    ("v1.6.6 审批弹窗提交绑定", "$('#approvalSubmit')", 1),
    ("v1.6.6 astep 已做颜色", "html[data-theme=dark] .astep.on{background:var(--okSoft)", 1),
    ("v1.6.6 覆盖账本已放弃单独色", "const COV = {read:['已读','c-ok'], partial:['部分读','c-warn'], skipped:['已放弃','c-skip']};", 1),
    ("v1.6.6 一句话结论全文", "const verdictTxt = String(b.verdict || '').trim();", 1),
    ("v1.6.6 审批状态 chip 语义色", "const stCls = (st === 'approved' || st === 'used') ? 'c-ok'", 1),
]
# v1.5.25：必须不再出现的旧重复块（单案概览/研判摘要与研判报告冲突；网页不显示 Word 封皮信息表）
FORBIDDEN = [
    ("v1.6.1 首页每案 8 阶段流程表已删除（HTML）", 'id="dashFlow"'),
    ("v1.6.1 阶段表展开按钮已删除", "btnFlowAll"),
    ("v1.6.1 阶段表渲染代码已删除", "const FLOW_LIMIT"),
    ("v1.6.1 阶段表容器引用已删除", "$('#dashFlowBd')"),
    ("v1.6.1 阶段表表头变量已删除", "fhCells"),
    ("v1.5.59 改角色英文角色码 window.prompt 残留（必须已删除）", "prompt(t('user.chRolePrompt')"),
    ("v1.6.0 模型说明中文前缀英文串（必须已删除）", "自带 API (BYOK) · key stored"),
    ("旧单案概览块（与研判报告重复）", 'id="ovFold"'),
    ("旧研判摘要卡（与研判报告重复）", 'id="synthCard"'),
    ("网页研判报告的 Word 封皮信息", "rpt.meta"),
    ("覆盖看板外层容器误当网格（竖排根因）", 'id="covFaces" class="cov-faces"'),
    ("简报底部重复按钮（应已删除）", "brief.openFull"),
    # v1.5.31 顶栏与折叠区去重：这三块是「案件详情 / 简报 / 页签」三处重复的根源，必须不再回来
    ("折叠区 KPI 五行（已删除）", 'id="kpis"'),
    ("摘要条重复统计（已删除）", 'id="summAudit"'),
    ("摘要条阶段进度（已删除）", 'id="summStage"'),
    ("研判明细大标题副标题（已删除）", 'data-i18n="analyze.viewSub"'),
    # v1.5.32：简报里的「覆盖数字块」与自动状态卡重复，已删
    ("简报覆盖数字块（已删除）", "t('brief.tileCov')"),
    ("v1.6.6 申请高危审批 window.prompt 已删除", "window.prompt(t('apv.prompt'))"),
    ("v1.6.6 简报结论 150 字截断已删除", "cut(verdictTxt, 150)"),
]
# v1.5.31：位置断言 —— 证据面覆盖必须落在简报默认页（在 tp-brief 之后、tp-claims 之前）
POSITIONS = [
    ("证据面覆盖位于简报页内", ['id="tp-brief"', 'id="covFaces"', 'id="tp-claims"']),
    # v1.5.32 首屏顺序 = 自动化状态卡 → 覆盖面卡（含 8 类账本明细）→ 简报正文
    ("首屏顺序：自动化 → 覆盖面 → 简报", ['id="autoCard"', 'id="briefFacesCard"', 'id="briefBody"']),
    ("覆盖面卡内：16 面 → 账本 → 简报", ['id="briefFacesCard"', 'id="covLedger"', 'id="coverage"', 'id="briefBody"']),
    ("运行与交付检验折叠区已挪进运行记录页签", ['id="tp-chain"', 'id="caseFold"', 'id="tp-claims"']),
]
SIZE_FLOOR = 480000          # 整文件被换成旧副本时字节数会明显缩水（v1.4.39=497,614）


def fetch(base):
    url = base.rstrip("/") + "/"
    with urllib.request.urlopen(url, timeout=20) as r:
        return r.read().decode("utf-8", "replace")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8083")
    ap.add_argument("--file", default="")
    a = ap.parse_args()
    try:
        html = open(a.file, encoding="utf-8").read() if a.file else fetch(a.base)
    except Exception as e:                                    # noqa: BLE001
        print("FAIL 取页面失败：%s: %s" % (type(e).__name__, e))
        return 1
    size = len(html.encode("utf-8"))
    print("=" * 60)
    print("UI 功能标记门禁 · 来源=%s · 字节=%d" % (a.file or a.base, size))
    print("=" * 60)
    fails = 0
    for name, mark, need in MANIFEST:
        n = html.count(mark)
        ok = n >= need
        if not ok:
            fails += 1
        print("  [%s] %-24s %-22s 命中 %d（要求 ≥%d）"
              % ("PASS" if ok else "FAIL", name, mark, n, need))
    for name, mark in FORBIDDEN:
        n = html.count(mark)
        ok = n == 0
        if not ok:
            fails += 1
        print("  [%s] %-24s %-22s 命中 %d（要求 0）"
              % ("PASS" if ok else "FAIL", name, mark, n))
    for name, anchors in POSITIONS:
        idx = [html.find(x) for x in anchors]
        ok = all(i >= 0 for i in idx) and idx == sorted(idx) and len(set(idx)) == len(idx)
        if not ok:
            fails += 1
        print("  [%s] %-24s %-22s 位置 %s（要求递增）"
              % ("PASS" if ok else "FAIL", name, " < ".join(anchors), idx))
    ok_size = size >= SIZE_FLOOR
    if not ok_size:
        fails += 1
    print("  [%s] %-24s %-22s 实际 %d（要求 ≥%d）"
          % ("PASS" if ok_size else "FAIL", "页面体量下限", "SIZE_FLOOR", size, SIZE_FLOOR))
    print("-" * 60)
    print("总计: pass=%d fail=%d  RESULT=%s"
          % (len(MANIFEST) + len(FORBIDDEN) + len(POSITIONS) + 1 - fails, fails,
             "PASS" if fails == 0 else "FAIL"))
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
