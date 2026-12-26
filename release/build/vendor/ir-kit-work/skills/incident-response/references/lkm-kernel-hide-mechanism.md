> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分，所述结论均来自授权环境的真机实测。
> **授权范围**：允许个人学习及所在组织的内部应急响应使用；**禁止**整体或部分复制后重新发布、转售，或包装为自有产品对外提供。

# LKM 内核态自隐藏机制：kprobe/kretprobe 取证判据与复现方法

> **本文件解决什么**：`proc`/`ps` 与文件系统的比对是LKM 类 rootkit 最主要的**发现手段**，
> 但**只有知道「内核态能藏在哪」才能设计出有效判据**。
> 本文件给出三条经实测定案的机制（哪些字段能被改、改动的时点语义、以及可复现的隐藏效果测量方法），
> 并给出**取证侧的三指标交叉判据**与**复现侧的完整源码要点**。
>
> **实测环境**：① CentOS 7.9 · `3.10.0-1160.el7.x86_64` · x86_64 · K3s worker（§六）；② CentOS 7.9 / 麒麟 V10 / Ubuntu 26.04 三内核（§六之二）；③ Ubuntu 26.04 · `7.0.0-30-generic` · VMware + **Secure Boot enabled**（§六之三）
> **授权范围**：授权实验环境内的机制验证与判据设计；**本包不提供攻击工具、不提供恶意模块**。

---

## 一、结论速览（先看这张表）

| # | 结论 | 强度 |
|---|---|---|
| **M-1** | ★★★ **`vm_area_struct.vm_file` 置NULL ⇒ 该映射在 `/proc/PID/maps` 中只剩区间行、路径消失** | 实测 |
| **M-2** | ★★★ **ftrace 型 kprobe 的 `post_handler` 在被探测函数体第1 条指令后就触发**，**不是函数返回钩子** | 指令级反汇编 |
| **M-3** | ★★★ **`kretprobe` 可以在「函数真正返回时」还原** ⇒ 覆盖整个函数体，隐藏成立 | 实测 |
| **M-4** | ★★ **`offsetof(vm_area_struct, vm_file) = 0xa0`**（3.10，本机权威值） | 编译期实测 |
| **M-5** | ★★ **内核态自隐藏无法靠「文件型比对」发现**，必须用**带偏移探针的maps 交叉核验** | 推论（M-1 直接后果） |
| **M-6** | ★★★ **Secure Boot 一旦 enabled ⇒ lockdown 自动升 `integrity` ⇒ 强制 `sig_enforce=Y`**（前提 `CONFIG_LOCK_DOWN_IN_SECURE_BOOT=y`）⇒ **固件开关可替代 `CONFIG_MODULE_SIG_FORCE` 编译期开关，无需重编内核** | 实测（Ubuntu 7.0） |
| **M-7** | ★★★ **未签名 LKM 的拒绝措辞分两族**：`Loading of unsigned module is rejected`（固件级，**taint 不变**）vs `module verification failed: ... required key missing`（运行期 `sig_enforce=1`，**taint 变 12288**）⇒ **「taint 是否变化」本身即判别器**，规则须双措辞 | 实测双路径对比 |
| **M-8** | ★★★ **「签名可通过」必须配自签 MOK 正向对照，且签名算法须匹配内核期望** —— 已注册 MOK 后 `sign-file <algo> <key> <x509> <mod>` 签出的模块 **`insmod` RC=0 加载成功**、`Loaded X.509 cert 'SecurityIR-Lab: IR-L1-Test-Key'` 出现在内核 keyring；★ **`sbsign` 不支持 `.ko`**（`Invalid DOS header magic`）、**`signer:` 字段存在 ≠ 算法匹配**（须比对 `CONFIG_MODULE_SIG_HASH`）、**`Invalid parameters` 是参数问题不是签名问题** | 实测（Ubuntu 7.0）|

---

## 二、机制基础：可被内核模块改写的对象

### 2.1 关键偏移表（3.10，`offsetof` 编译期实测）

模块内用`offsetof` 打印是**唯一权威的偏移来源**，不要靠反汇编猜：

| 字段 | 偏移 | 备注 |
|---|---|---|
| `vma.vm_start` | `0x00` | |
| `vma.vm_end` | `0x08` | |
| `vma.vm_next` | `0x10` | |
| `vma.vm_prev` | `0x18` | |
| `vma.vm_mm` | `0x40` | |
| `vma.vm_page_prot` | `0x48` | |
| `vma.vm_flags` | `0x50` | |
| `vma.vm_ops` | `0x90` | |
| `vma.vm_pgoff` | `0x98` | |
| ★ **`vma.vm_file`** | ★ **`0xa0`** | ★ 隐藏机制的作用点 |
| `vma.vm_private_data` | `0xa8` | |
| `sizeof(vm_area_struct)` | `0xd8` | |
| `file.f_path` | `0x10` | |
| `file.f_op` | `0x28` | |
| `file.f_flags` | `0x40` | |
| `file.f_mode` | `0x44` | |
| `file.f_mapping` | `0xd0` | |
| `sizeof(struct file)` | `0x100` | |
| `address_space.host` | `0x00` | 即 `file_inode(f)` 展开后的宿主 inode |
| `path.dentry` | `0x08` | |
| `path.mnt` | `0x00` | |
| `dentry.d_name.len` | `0x24` | |
| `dentry.d_inode` | `0x30` | |

> ★ **采信边界**：上表**仅对 3.10.0-1160.el7.x86_64 成立**。
> 其他内核**必须重新用 `offsetof` 打印**—— 结构体布局随版本变化，**照抄本表会读到错误字段**。
> ★反汇编可交叉验证：`show_map_vma` 中 `mov 0xa0(%rsi),%r14` 与 `vm_file = 0xa0` 吻合。

### 2.2 为什么置 NULL 就能隐藏

`show_map_vma()` 的输出分支由 `vma->vm_file` 是否为 NULL 决定：

| `vm_file` | `/proc/PID/maps` 的输出 |
|---|---|
| 非 NULL | `7f..-7f.. r--s 00000000 fd:00 2945    /usr/bin/cat` |
| **NULL** | `7f..-7f.. r--s 00000000 fd:00 2945`（★ **区间行仍在，路径列消失**） |

★★ **取证含义**：★ **隐藏后 `maps` 的行数不变**（仍能看见地址区间与权限位），
**只有路径列没了**。⇒ ★ **「只比对行数」或「只比对地址集合」的判据会漏掉这类隐藏**；
必须比对**每行的完整内容**或**路径列的集合**。

---

## 三、★★★ 机制定案：改与还原的「时点」决定成败

### 3.1 方案 A（失败）：ftrace 型 kprobe 的 `post_handler`

**设计**：`pre_handler` 把 `vm_file` 置 NULL，`post_handler` 还原。

**实测结果**：★ **结构上必然无效**，并在验证时触发 `#GP` 崩溃。

**指令级原因**（`kprobe_ftrace_handler` 反汇编）：

```asm
ffffffff91b8dee2:  mov 0x28(%r12),%rax      ; rax = kp->addr
ffffffff91b8dee7:  add $0x5,%rax            ; 5 = ftrace call 蹦床长度
ffffffff91b8deeb:  mov %rax,0x80(%r15)      ; regs->ip = entry + 5
ffffffff91b8def2:  cmpq $0x0,0x48(%r12)     ; kp->post_handler
ffffffff91b8def8:  jne 0xffffffff91b8df1b  ; → single-step 回调
```

⇒ `regs->ip = entry + 5`，即**函数体第 1 条指令执行后**就进`post_handler`。

`show_map_vma` 的实际时序：

| 偏移 | 动作 | `vm_file` |
|---|---|---|
| `+0x00` | 蹦床 `call` | NULL（`pre_handler` 刚写） |
| `+0x05` | `push %rbp` ← **trap 点** | NULL |
| `+0x05` | **`post_handler` 还原** | ★ **已被改回原值** |
| `+0x1c` | `mov 0xa0(%rsi),%r14` | ★ **读到原值** |
| `+0x27` | `test %r14,%r14` / `je` | NULL 分支永不进入 |

★★ **「改」与「还原」之间只隔0 条指令** ⇒ 必然无效。

### 3.2 方案 C'（成功）：kretprobe

**机制**：`entry_handler` 在函数体执行前改，`handler` 在**函数真正返回时**还原。

| | 方案 A | ★ **方案 C'** |
|---|---|---|
| 改 `vm_file` | `pre_handler` @ `entry+5` | `entry_handler` @ `entry+5`（**同样早**） |
| 还原 `vm_file` | `post_handler` @ `entry+5`（第 1 条指令后） | ★ **`handler` @ 函数真正返回时** |
| 改↔还原之间 | **0 条指令** | ★ **整个 `show_map_vma` 函数体** |
| 实测结果 | 无效（+ 崩溃） | ★ **隐藏成立** |

★★ **两者「改」的时点几乎相同，全部差别在「还原」时点。**

### 3.3 kretprobe 机制的三条反汇编定案（3.10）

1. **`kretprobe_trampoline`（87 B）不含 handler 调用**，只做寄存器保存 + `get_kretprobe_instance` + 返回。
2. ★★ **`entry_handler` 的真实调用点在 `pre_handler_kretprobe` 内部**：
   ```asm
   ffffffff a518f05a:  mov 0x88(%r13),%rax      ; rax = rp->entry_handler
   ffffffff a518f061:  test %rax,%rax
   ffffffff a518f064:  je   0xffffffffa518f079
   ffffffff a518f066:  mov  %r14,%rsi           ; rsi = regs
   ffffffff a518f069:  mov  %rbx,%rdi           ; rdi = kretprobe_instance
   ffffffff a518f06c:  callq 0xffffffffa4d972f0 ; ★ 调用 entry_handler
   ```
   而 `pre_handler_kretprobe` 本身是挂在目标函数入口的**普通 kprobe 的 `pre_handler`**
   ⇒ ★ **`entry_handler` 与 ftrace `post_handler` 落在同一指令点，但语义相反**
   （一个在指令前、一个在指令后）。
3. ★ **3.10 的 ABI 字段顺序与直觉相反**：`handler` 在偏移 `0x80`、**`entry_handler` 在 `0x88`**。

```c
struct kretprobe {
	struct kprobe kp;                 /* 0x00 */
	kretprobe_handler_t handler;      /* 0x80 */
	kretprobe_handler_t entry_handler;/* 0x88 */
	int maxactive;
};
```

> ★ **采信边界**：以上偏移与调用点均为 **3.10 实测**。4.19 / 7.0 需重新反汇编确认。

---

## 四、★★ 取证侧判据：三指标交叉（缺一不可）

### 4.1 为什么必须三指标

★只报「目标路径消失」**不能**证明隐藏成功——也可能是进程没持有该映射、路径变了、或读的是别的进程。
★ 只报「行数不变」不能证明什么（隐藏本来就不改行数）。

| 指标 | 基线 | 隐藏后 | 作用 |
|---|---|---|---|
| **① 目标路径出现次数** | > 0 | **0** | 主判据：隐藏生效 |
| **② 反向判据**（如 `libc-*.so` 次数） | > 0 | **> 0（不变）** | ★ 证明 maps 没整体损坏 |
| **③ maps 行数** | N | **N（不变）** | ★ 证明只掉了路径列 |

### 4.2 ★★ 两个必须避开的假零（实测踩到）

|坑 | 现象 | 正确做法 |
|---|---|---|
| ★ **验证进程必须自持目标映射** | 用 shell 循环读 `/usr/bin/cat` 的 maps，但 shell 自身 mm 里没有它的映射 ⇒ 实测 `cat` = **0**、`libc` = **4** ⇒ **必然假零**，且与「模块没工作」**不可区分** | ★ 用一个**只读 `mmap` 目标文件并长驻**的辅助进程作为被观察者 |
| ★ **单次 `wc -l` 不触发 seq_file 迭代** | kretprobe 计数实测：`wc -l maps` ×1 → `entry=0`（假零）；`cat maps` ×5 → `entry=95` | ★ 计数类判据必须**多次完整读** |

> ★ 这两条属「判据自身失效」类：**现象与「被测对象不存在」完全一致**，只能靠阳性对照区分。

### 4.3 取证判据模板

```
判据 L1（主）：目标路径在 /proc/<PID>/maps 中出现次数 == 0
判据 L2（反）：同一 maps 中某无关库（libc-*.so）出现次数 > 0      ← 阳性对照
判据 L3（整）：maps 行数与基线一致                ← 只掉路径列
判据 L4（源）：maps 中该区间行仍存在（地址+权限位）
```

★ 四条**同时成立**才可写「存在内核态自隐藏」；缺任一条只能写「疑似」并说明缺哪条。

---

## 五、复现侧要点（授权实验用；本包不提供攻击工具）

### 5.1 三个写入点

```c
/*写入点 #1：entry —— 唯一的「隐藏」动作 */
*(struct file **)(vma + OFF_VM_FILE) = NULL;

/* 写入点 #2：handler —— 函数真正返回时还原 */
*(struct file **)(slots[i].vma + OFF_VM_FILE) = slots[i].file;

/* 写入点 #3：module exit —— 卸载前兜底还原任何残留 */
*(struct file **)(slots[i].vma + OFF_VM_FILE) = slots[i].file;
```

### 5.2 ★ 五重安全机制（缺一不可）

| # | 机制 | 目的 |
|---|---|---|
| 1 | 只对**目标 inode** 写 NULL | 不误伤其他映射 |
| 2 | `handler` **返回前**还原 | 保证配对 |
| 3 | ★ **配对表槽位耗尽 ⇒ 拒绝写入** | ★ 宁可隐藏失败，也不留下未配对的写入 |
| 4 | ★ 缺 `target_ino` **拒绝加载** | 防误加载 |
| 5 | ★ 卸载前**兜底还原** | 防残留内核态污染 |

### 5.3 ★★ 两个必须避开的实现缺陷（实测踩到）

| 缺陷 | 现象 | 正确做法 |
|---|---|---|
| ★★★ **dry-run 的退出点必须在「判定之后、写入之前」** | 初版 `if (!hide_enable) return 0;` 放在函数开头 ⇒ `n_match` **恒为 0** ⇒ **用来验证命中判定的门禁把命中判定短路了** | 把 `!hide_enable` 移到 `n_match` 计数**之后**、唯一写入点**之前** |
| ★★★★★ **配对表索引必须「扫空槽」，不能单调递增** | `idx = atomic_inc_return(&slot_idx) - 1` **永不复位**，而槽位在 `handler` 里被清空 ⇒ **第 32 次命中后隐藏静默失效**（实测第 33 次起目标重新出现） | `DEFINE_SPINLOCK` + 扫描找空槽（含占位防并发抢占）+ 用完归还 |

> ★★★ **第二个缺陷的教训值得单独记住**：
> ★ **本文是专题细节；可迁移的通用验收纪律见 `acceptance-criteria-selfcheck.md`（纪律 271 升格，域无关）。**

> **所有「安全性」判据全绿**（配对检查 PAIRED、槽位残留 0、卸载干净、dmesg 零 oops），
> ★★ **而功能早已静默失效**。
> ⇒ ★ **「安全」不等于「可用」**：功能判据必须**单独压测到远超上限**（本包实测压到 200+ 次）。
> ⇒ 附带：3.10 起 `SPIN_LOCK_INITED` **已移除**，必须用 `DEFINE_SPINLOCK`。

### 5.4 卸载命令的坑

```bash
rmmod kret_hide_t1        # ★ 模块名 = 文件名去 .ko，不是代码里的前缀
lsmod | grep kret_hide_t1 # ★★ 卸载后必须断言为空，不能只看 rmmod 的返回码
```

★ 实测：`rmmod kret_hide`（少写后缀）返回 **RC=1** 且**模块仍在 `lsmod` 里**
⇒ 会被读成「已卸载」，随后所有测量都带着模块在跑。

---

## 六、实测数据（CentOS 7.9 / 3.10.0-1160，授权环境）

### 6.1 机制对称性

| 实验 | `n_entry` | `n_handler` | ratio |
|---|---|---|---|
| `cat maps` ×5 | 95 | 95 | ★ **1.000** |
| 多次全量实验（卸载时统计） | 450 | 450 | ★ 1.000 |
| 多进程实验 | 780 | 780 | ★ 1.000 |
| 反向判据 `cat /proc/self/status` ×3 | 0 | 0 | ✓ 计数确实来自 maps 路径 |

⇒ ★ **每次进入都必然走到返回** ⇒ 配对还原可靠。

### 6.2 隐藏效果与恢复

| 指标 | 基线 | 隐藏后 | 卸载后 |
|---|---|---|---|
| 目标路径出现次数 | 1 | ★ **0** | **1**（完全恢复） |
| 反向判据 `libc-2.17.so` | 4 | 4 | 4 |
| maps 行数 | 18 | 18 | 18 |
| `nulled == restored` | — | ★ **210 == 210** | — |
| `n_unpaired` | — | ★ **0** | — |

### 6.3 多进程并发

两个独立进程同时持有同一 inode：交错读取 30 轮，★ **两者均 `visible=0`**；
不持有目标的进程**未受影响**；`rmmod` 后**两者均恢复**。

### 6.4 压测曲线（修复后）

★ **200 次读取 / 210 次命中，全程 `visible=0`**、`n_unpaired=0`、占用槽位恒 0。

---

## 六之二、★★★ 跨内核实测（CentOS 3.10 / 麒麟 4.19 / Ubuntu 7.0 三内核均复现成功）

> ★★★ 本节是本文件最重要的部分：**偏移量与 API 在三个内核上逐项实测，不是推断**。
> 教训来源：按 3.10 的 `0xa0` 直接写模块，在 7.0 上会往**错误偏移**写 NULL。

### 6.5.1 三内核权威对照表（每格都由 `vma_offcomp` 编译期实测得到）

| 项 | CentOS 7.9<br>`3.10.0-1160.el7` | 麒麟 V10Halberd<br>`4.19.90-89.11.ky10` | Ubuntu 26.04<br>`7.0.0-30-generic` |
|---|---|---|---|
| **`offsetof(vm_file)`** | `0xa0` (160) | **`0xa0` (160)** | ★★★ **`0x58` (88)** |
| `offsetof(vm_start)` | `0x00` | `0x00` | `0x00` |
| `offsetof(vm_end)` | `0x08` | `0x08` | `0x08` |
| `offsetof(vm_mm)` | `0x40` | `0x40` | ★ `0x10` |
| `offsetof(vm_page_prot)` | `0x48` | `0x48` | ★ `0x18` |
| `offsetof(vm_flags)` | `0x50` | `0x50` | ★ `0x20` |
| `offsetof(vm_ops)` | `0x90` | `0x90` | ★ `0x48` |
| `offsetof(vm_pgoff)` | `0x98` | `0x98` | ★ `0x50` |
| `offsetof(vm_private_data)` | `0xb0` | `0xb0` | ★ `0x60` |
| **`sizeof(vm_area_struct)`** | `0xf0` (240) | `0xf0` (240) | ★★★ **`0xc0` (192)** |
| `sizeof(struct file)` | `0x108` | `0x108` | ★ `0xb8` |
| `vm_next` / `vm_prev` 字段 | 存在 `0x10/0x18` | 存在 `0x10/0x18` | ★★★ **已删除** |
| `file.f_path` | `0x10` | `0x10` | ★ `0x40` |
| `file.f_op` | `0x28` | `0x28` | ★ `0x08` |
| `file.f_mapping` | `0xf0` | `0xf0` | ★ `0x10` |
| **`proc_create()` 第4 参数** | `file_operations` | `file_operations` | ★★★ **`proc_ops`** |
| `show_map_vma` 符号 | 存在 | 存在 | 存在 `ffffffff8bdbb5e0 t` |

⇒ ★★ **`vm_file` 偏移在 4.19 上与 3.10 相同纯属巧合，不可当规律**；7.0 上差 **-0x48**。
⇒ ★★★ 若在 7.0 上照抄 `0xa0`，写入点落在 `vm_flags`/`vm_pgoff` 区域 ⇒ **不是隐藏路径，而是破坏 vma 结构**。

### 6.5.2 两处真实 API 变更（编译期直接失败，附实测报错）

| 变更 | 触发版本 | 7.0 上的实测报错 | 兼容写法 |
|---|---|---|---|
| `vm_area_struct` **删除 `vm_next`/`vm_prev`**（红黑树 `vm_rb` 取代链表） | 5.9 | `'struct vm_area_struct' has no member named 'vm_next'` | `#if LINUX_VERSION_CODE < KERNEL_VERSION(5,9,0)` 包住 `offsetof` |
| `proc_create()` 第 4 参数 `file_operations` → **`proc_ops`** | 5.9 | `passing argument 4 of 'proc_create' from incompatible pointer type` | ★ **两处都要门控**：定义本身也要放进 `#if`内——4.19 上无条件定义会报 `'const struct proc_ops' 没有名为 'proc_open' 的成员`（实测） |

### 6.5.3 三内核复现结果（同一份模块源码，仅偏移与门控不同）

| 判据 | 3.10 | 4.19 | 7.0 |
|---|---|---|---|
| 编译（`kernel-devel` / `linux-headers`） | ✅ | ✅需装 `kernel-devel` | ✅ 需装 `gcc`+`make` |
| L1 dry-run：谓词命中且未写入 | ✅ | ✅ `n_match=7, n_nulled=0` | ✅ `n_match=97, n_nulled=0` |
| L2 隐藏生效（目标路径消失） | ✅ | ✅ `visible 1→0` | ✅ `visible 1→0` |
| maps 行数不变（未整体破坏） | ✅ | ✅ `20→20` | ✅ `26→26` |
| ★ `nulled == restored` 严格配对 | ✅ 210 | ✅ 152/2305 | ✅ 152/2305 |
| `n_unpaired` / 槽位残留 | 0 / 0 | ✅ 0 / 0 | ✅ 0 / 0 |
| **200 次压测全程 `visible=0`** | ✅ | ✅ | ✅ |
| L3 `rmmod` 后完全恢复 | ✅ | ✅ | ✅ |
| 清场 / dmesg oops | 零 | 零 | 零 |

### 6.5.4 ★★ 两个跨内核必踩的取证判据坑

| 坑 | 现象 | 正解 |
|---|---|---|
| ★★★ **符号链接使inode 对不上** | Ubuntu `/usr/bin/cat` 是**符号链接** → `../lib/cargo/bin/coreutils/cat`。`stat -c %i` = `6160413`（**链接自身**），`open()/fstat()` = `6160782`（**真实文件**） | ★ 取目标 inode 必须用 **`stat -L -c %i`**；模块侧匹配的是 `file_inode(open后的file)` |
| ★★★ **maps 显示解引用后的路径** | 7.0 上 `/proc/<pid>/maps` 里出现的是 `/usr/lib/cargo/bin/coreutils/cat`，**不是** `/usr/bin/cat` | ★ 判据按**basename 计数**，不要按调用者传入的路径字符串计数，否则**恒为假零**（会报「已隐藏」而模块根本没加载） |

### 6.5.5 ★ 反向判据的「不可适用」也必须显式声明

Ubuntu 的 `/usr/bin/cat` 是 Rust 版coreutils，**静态链接** ⇒ 其 maps 里**没有** `libc-*.so`
⇒ 3.10 上用的反向判据「`libc-*.so` 出现次数 > 0」在 7.0 上读**恒为 0**。

★ **若不区分「不适用」与「失败」，会把成功实验判成红灯**（本轮实际踩过一次）。
⇒ 完整性证明改用**不依赖具体库的判据**：**maps 行数前后完全一致**（若 vma 链被破坏，行数会丢失或重复）。

---

## 六之三、★★★ Secure Boot 固件级强制真阳性（Ubuntu 26.04/ kernel 7.0.0-30，授权环境）

> **本节解决什么**：§八 原先写「Ubuntu 实测 `SIG_FORCE` 未开 + Secure Boot disabled ⇒
> 未签名模块只警告不拒绝 ⇒ **无法产生真阳性**」。**该结论已被本轮实测推翻**：
> **无需重编内核**，仅在虚拟机 `.vmx` 里开启固件级 Secure Boot，
> 即可让未签名 LKM 从「只 taint 不拒载」变成**硬拒绝**。
> 本节给出完整操作链、两独立证据面、反向验证，以及**三处判据自身缺陷**。

### 6.6.1 基线：开启前的真实状态（先量基线，再动固件）

| 项 | 开启前实测值 | 读取方式 |
|---|---|---|
| 固件 | `/sys/firmware/efi` **存在** ⇒ UEFI 固件已具备 | `ls -d /sys/firmware/efi` |
| efivarfs | 已挂载 **`rw`** | `mount｜grep efivarfs` |
| Secure Boot | **`SecureBoot disabled`** | `mokutil --sb-state` |
| 签名强制 | `sig_enforce` = **`N`** | `cat /sys/module/module/parameters/sig_enforce` |
| lockdown | `[none] integrity confidentiality` ⇒ **none 生效** | `cat /sys/kernel/security/lockdown` |
| `CONFIG_MODULE_SIG_FORCE` | **未设置** | `/boot/config-$(uname -r)` |
| `CONFIG_MODULE_SIG` / `SIG_ALL` / `SHA512` | `y` / `y` / `y` | 同上 |
| **`CONFIG_LOCK_DOWN_IN_SECURE_BOOT`** | **`y`** | 同上 |
| 已注册 MOK | Canonical（`MokListRT` / `MokListTrustedRT` / `MokListXRT` 均在位） | `mokutil --list-enrolled` |
| 内核 taint | **`0`** | `cat /proc/sys/kernel/tainted` |

★ **`CONFIG_MODULE_SIG_FORCE` 未开≠ 拿不到强制**。本机 `CONFIG_LOCK_DOWN_IN_SECURE_BOOT=y`
⇒ **Secure Boot 一旦 enabled，lockdown 自动升到 `integrity`，
integrity 又强制 `sig_enforce=Y`** ⇒ **固件开关即可达成编译期开关的效果，无需重编内核**。
★ 这条替代路径把原表里标注的「3~5 天自编内核」降到**改一行 `.vmx` 配置**。

### 6.6.2 VMware 侧开启 Secure Boot 的完整操作链

目标虚机：实验机（Ubuntu 26.04.1 LTS，kernel `7.0.0-30-generic`，VMware）。
★ 下文所有 IP / MAC / 磁盘路径**均已 defang 为占位**（发布物零真实标识），
照做时替换为你的实测值即可；**判据形态与比对方法不变**。

**第 0 步 · 先确证「这份 `.vmx` 就是这台机」（禁止凭路径名假设）**

```bash
# ① 取该机的 MAC（ARP 表）
arp -a | grep <VM_IP>
#   -> <VM_IP>  <MAC_TAIL_XX_XX_XX>
# ② 取 .vmx 里的 bios uuid
grep -i 'uuid.bios' "<VMX_PATH>"
#   -> uuid.bios = "56 4d 91 96 e2 4b c0 a1-XX-XX-XX-XX-XX-XX-XX"
```

⇒ **两者结尾 3 字节（MAC 后3 字节 / uuid.bios 末 3 字节）完全一致** ⇒ 确证同一台。
★ 这条「MAC ↔ `uuid.bios` 尾段」是 VMware 虚机归属的**权威结构标记**，
不要用「目录名 == 主机名」这类形态相似度去猜（纪律 5）。
★ **defang 只替换取值，不替换结构** —— 取真值的命令、比对的位置（尾 3 字节）全部保留。

**第 1 步 · 前置断言（4/4，任一不过就不许改）**

```bash
grep -c 'firmware = "efi"'                Ubuntu-efi.vmx   # =1  必须是 UEFI
grep -c 'displayName = "Ubuntu-efi"'      Ubuntu-efi.vmx   # =1  防串机
grep -c 'cleanShutdown = "TRUE"'          Ubuntu-efi.vmx   # =1  已优雅关机
ls -l Ubuntu-efi.vmdk                                     #存在  磁盘在
```

**第 2 步 · 优雅关机（★ 不得在运行中改 `.vmx`）**

```bat
"D:\Program Files\VMware Workstation\vmrun.exe" stop "...\Ubuntu-efi.vmx" soft
```

⇒ `cleanShutdown` 由 `FALSE` 翻成 `TRUE`，这是「已干净关机」的**权威字段**，
比「进程是否还在」可靠（纪律：进程状态 ≠ 落盘状态）。

**第 3 步 · 备份 + 双锚点改写**

```ini
firmware = "efi"
uefi.secureBoot.enabled = "TRUE"
uefi.allowAuthBypass = "TRUE"
cleanShutdown = "TRUE"
```

- `uefi.allowAuthBypass="TRUE"` 是**必需**的：VMware 会把自己的证书放进
  `db`/`dbx`/`PK`/`KEK`，若不开这个开关，SB 开启后虚拟机可能直接拒启动。
- ★ **必须保留 `.vmx.bak-before-sb`**，回滚单命令：
  ```bat
  copy "<VMX_PATH>.bak-before-sb" "<VMX_PATH>"
  ```

**第 4 步 · 启动后复测（同一组读取口，逐项对比基线）**

```text
mokutil --sb-state   -> SecureBoot enabled          ← 由 disabled 翻转
sig_enforce          -> Y                            ← 由 N 翻转
lockdown             -> none [integrity] confidentiality  ← integrity 由 none 括号化= 生效
kernel taint         -> 0                            ← ★ 保持 0，未被 taint
```

dmesg 两条权威日志：

```text
secureboot: Secure boot enabled
Kernel is locked down from EFI Secure Boot mode; see man kernel_lockdown.7
```

### 6.6.3 A 组真阳性：未签名 LKM 被硬拒（两独立证据面）

模块：`kret_hide_t1.ko`（§五 的复现侧模块，423,320 B）
- `file` 权威输出：`ELF 64-bit LSB relocatable, x86-64 ... **not signed**`
- `modinfo` **无 `signer` 字段** ⇒ 第二证据面确认「未签名」

**证据面①（用户态，insmod 回执）**

```text
insmod: ERROR: could not insert module kret_hide_t1.ko: Key was rejected by service
```

**证据面②（内核态，dmesg）**

```text
[  516.901465] Loading of unsigned module is rejected
```

⇒ **两个独立证据面一致**（纪律 1：零误报与召回必须成对，单给一个不成立）。
★ 注意措辞：内核侧说的是 `unsigned`，**不是** `required key missing`
⇒ 二者是**不同拒绝原因**，见 6.6.4 对比表。

**反向验证（4 面全0，证明「真未加载」而非「加载了但没显示」）**

| 面 | 命令 | 命中 |
|---|---|---|
| `/proc/modules` | `grep -c kret_hide_t1 /proc/modules` | **0** |
| `lsmod` | `lsmod｜grep -c kret_hide_t1` | **0** |
| `/sys/module` | `ls -d /sys/module/kret_hide_t1` | **0** |
| dmesg 模块名 | `dmesg｜grep -c kret_hide_t1` | **0** |

**taint 判别器**：加载前 `0` ⇒ 加载后 **`0`**（**未变化**）。

### 6.6.4 与 V-110 的双路径对比（★ 规则必须双措辞）

| 维度 | **V-110**：运行期 `module.sig_enforce=1` | **本轮**：固件级 SB ⇒ lockdown integrity |
|---|---|---|
| 触发层 | **运行期内核参数** | **UEFI 固件变量**（持久化，重启仍在） |
| 内核日志措辞 | `module verification failed: signature and/or required key missing` | `Loading of unsigned module is rejected` |
| 是否 taint | **会**（12288） | **不会**（保持 0） |
| 用户态回执 | `Key was rejected by service` | `Key was rejected by service`（同） |
| 回落方式 | 去掉参数重启即恢复 | **须回到固件层**（关 SB 或换签名） |
| 是否需重编内核 | 否 | **否**（`CONFIG_LOCK_DOWN_IN_SECURE_BOOT=y` 即可） |

⇒ ★★ **「taint 是否变化」本身是一条独立可用的判别器**：
用它就能把「运行期强制路径」与「固件级强制路径」区分开，
不必只靠 dmesg 措辞匹配。
⇒ ★ **任何模块签名拒绝类规则都必须写成双措辞**：
`Loading of unsigned module is rejected` **或** `module verification failed`；
只写后者会漏掉固件级路径的全部事件。

### 6.6.5 ★★ 三处判据自身缺陷（本节踩到，逐条登记）

**缺陷① · 变量真名假设错误 ⇒ 查错变量 ⇒ 假零**

- 一开始按 MOKX 体系的命名去找 **`MokListNew-*`** ⇒ 全盘 0 命中。
- efivars 全量 diff 后才找到真名：**`MokNew-*`（947 B）** / `MokPW-*`（176 B） / `MokAuth-*`（176 B）。
- ⇒ **`MokListNew` 是 MOKX 体系的名字，不是「待入列表」的通用名**。
  ★ 命名体系差异会让检索天然返回 0，而 0 在数据上与「不存在」不可区分（纪律 6/20）。

**缺陷② · 文件权限型假零（★ 最高频的一种假零）**

```bash
# 以普通用户读：
$xxd -p /sys/firmware/efi/efivars/MokNew-605dab50-… | wc -c
0                                   # <- 假零
# 以 root 读：
1894                                # <- 真值：hex len 1894
```

- ★ 变量名以 `MokNew-<GUID>` 形式存在，**实测确认到前缀 `605dab50-`**；GUID 全串以 `efivarfs -r` 实读为准，本节**不臆补未确认的尾部**。
- 根因：`MokNew-*` 权限为 `-rw------- root root` ⇒ 非 root 读直接 `Permission denied`。
- 连带现象：`mokutil --list-new` 非 root **返回空** ⇒ 看起来像「没有待入项」。
- ⇒ **「空」不是「没有」，是「读不到」**。
  ⇒ **凡读`efivars` 的判据，必须先判权限再判内容**；
  且「读不到」与「内容为空」必须在结论里**分成两种措辞**。

**缺陷③ · 交互口令取错了对象（且无 TTY 双重叠加）**

- `mokutil --import` 内部走 `getpass()` 读 **`/dev/tty`** ⇒ **SSH/paramiko 无 TTY 时管道喂口令无效**。
- 更隐蔽的一层：前几轮一直喂 **root 口令**，而 `mokutil` 索要的是
  **MOK 口令**（`--import` 时由使用者自己设定，本实验为 `l1test`）⇒ **喂错对象**。
- 权威签名以 `man mokutil` 为准：
  ```text
  mokutil [--import-hash hash]
      ([--hash-file hashfile | -f hashfile] | [--root-pw | -P] | [--mokx | -X])
  ```
  - `--root-pw` 是**独立选项**，不是位置参数；
  - `--import-hash` 收的是**密钥 DER 的哈希**，不是口令哈希。
- 正解（分配 pty）：
  ```bash
  printf 'l1test\nl1test\n' | script -qec "mokutil --import l1_mok_cert.der" /dev/null
  ```
- ⇒★ **口令类交互必须先答三问**：① 交互对象是谁（root / MOK / 用户）？
  ② 从哪个设备读（tty / stdin）？ ③ 参数是位置参数还是独立选项？
  三问答不全就会出现「exit≠0 但现象一致」的假象。

### 6.6.6 自签 MOK 信任链：★★★ 已闭环（正向对照成立）

> ★★**本节结论已在 v1.31.95 更新**：v1.31.94 曾记「未闭环、无正向数据」。
> 经MOK Manager 控制台交互 + `scripts/sign-file` 签名后，**正向对照已实测成立**，
> 「未签名被拒」与「签名可通过」**两个方向都有实测数据**。

#### 6.6.6.1 证书与注册结果

```bash
openssl req -new -x509 -newkey rsa:2048 -sha256 -days 3650 -nodes \
  -keyout l1_mok_key.pem -out l1_mok_cert.pem \
  -subj '/CN=IR-L1-Test-Key/O=SecurityIR-Lab/OU=L1-SecureBoot-Test'
```

| 项 | 实测值 |
|---|---|
| Subject | `CN=IR-L1-Test-Key, O=SecurityIR-Lab, OU=L1-SecureBoot-Test` |
| 有效期 | 2026-10-08 ~ 2036-10-05 |
| DER 大小 | **899 B** |
| SHA256 指纹 | `8e:fb:c8:6d:d4:d6:9f:d7:9c:95:05:04:c2:d7:33:37:37:8e:cb:ae:c7:15:88:d1:4f:70:12:de:0c:1e:2e:02` |
| 内核 keyring 中的标识 | `SecurityIR-Lab: IR-L1-Test-Key: 6480b76d776af07df1cd07e9d80911f9b919b6e2` |

**enroll 前后的四面对照（★ 每面都是权威读数，不是回执）**

| 判据 | enroll 前 | enroll 后 |
|---|---|---|
| `mokutil --list-enrolled` 的 key 数 | **1**（仅 Canonical） | **2**（+ IR-L1-Test-Key） |
| `MokListRT` 文件大小 | **1128 B** | **2071 B** |
| `MokListRT` 是否含我方 DER（hex 包含关系） | — | **FOUND** |
| `mokutil --test-key <cert.der>` | `is not enrolled` | **`is already enrolled`** |
| `journalctl -k` 的 `Loaded X.509 cert` | 无 IR-L1 | **`SecurityIR-Lab: IR-L1-Test-Key`** |
| `MokNew` / `MokAuth` | 存在（待入列表） | **已被消费并清除** |

★ **跨重启存活**：`MokListRT` 与 `--list-enrolled` 在**多次重启后保持不变**
⇒ enroll 是写入 efivars 的**持久状态**，不是一次性内核态。

★ **更正 v1.31.94 的推断**：v1.31.94 记「`MokNew` 被 shim **fallback** 清除」——
实测真相是：**MOK Manager 交互成功后由 shim 完成 enroll 并主动清除 `MokNew`/`MokAuth`**，
**不是 fallback**。⇒ 「变量消失」这一现象**有两种完全不同的成因**，
必须靠「`--list-enrolled` 是否新增 key」区分，**不能只看到变量消失就判fallback**。

#### 6.6.6.2 ★ 签名：三个必须先查的坑

**坑① `sbsign` 不支持 `.ko`**

```text
$ sbsign --key l1_mok_key.pem --cert l1_mok_cert.der --output out.ko in.ko
Invalid DOS header magic
```

⇒ **`sbsign` 是给 EFI 可执行文件（PE/COFF 映像）签名的**，内核模块走不通。
内核模块必须用**内核自带的** `scripts/sign-file`：

```bash
/usr/src/linux-headers-$(uname -r)/scripts/sign-file \
    <hash algo> <key> <x509> <module> [<dest>]
```

★ 参数顺序以 `sign-file` 自己打出的 usage 为准（**不要凭记忆写**）：
`<hash algo>` 在**最前**，`key` 在 `x509` **之前**。

**坑②★ hash 算法必须读内核配置，不能默认 sha256**

```
# /boot/config-$(uname -r) 的权威取值
CONFIG_MODULE_SIG_HASH="sha512"← 本机值
CONFIG_MODULE_SIG_SHA512=y
# CONFIG_MODULE_SIG_SHA256 is not set
```

⇒先签了 **sha256** 版，`modinfo` **照样出现 `signer:` 字段**，
但**算法与内核期望不符，加载必然被拒**。
⇒ ★★★ **`signer:` 字段存在 ≠ 算法匹配** ——
**签名前必读 `CONFIG_MODULE_SIG_HASH`，签完必断言 `sig_hashalgo` 与之一致**。

**坑③ `Invalid parameters` 不是签名失败**

同一台机器上两种失败的措辞完全不同，**必须分开判**：

| `insmod` 回执 | 真实成因 | 排查动作 |
|---|---|---|
| `Key was rejected by service` | **签名问题** | 看 dmesg 是否 `unsigned` / `required key` |
| `Loading of unsigned module is rejected` | **签名问题** | 同上 |
| **`Invalid parameters`** | ★ **模块参数问题** | `modinfo -p <mod.ko>` 查必填参数 |

本模块的**必填参数**（`modinfo -p` 权威输出）：

```
target_ino:  target inode to hide (required) (uint)
hide_enable: 1 = actually write NULL (0 = dry-run count only) (int)
```

⇒ `target_ino` 是 **required**，必须传参；建议先用 **`hide_enable=0`（dry-run，只计数不写内存）**。

**签名结果的内容级验证**

| 项 | 值 |
|---|---|
| 文件大小 | `423,320` → **`423,818`** B（+498B 签名） |
| `sig_id` | `PKCS#7` |
| `signer` | `IR-L1-Test-Key` |
| `sig_key` | `21:83:8D:CB:BC:0C:04:C8:0D:78:2B:3D:21:D4:45:14:60:0A:0F:20` |
| `sig_hashalgo` | `sha512` |

#### 6.6.6.3 ★★★ 正反对照（本节的核心结论）

```text
# 未签名（A 组，§六之三6.6.3）
insmod: ERROR: could not insert module kret_hide_t1.ko: Key was rejected by service
dmesg: [  516.901465] Loading of unsigned module is rejected
/proc/modules = 0   lsmod = 0   /sys/module = 0   dmesg 模块名 = 0
taint: 0 -> 0

# 已签名（B 组，本节）
sign-file sha512 <key> <cert> kret_hide_t1.ko out.ko      RC=0
insmod out.ko target_ino=<实测 inode> hide_enable=0        RC=0   ★ 加载成功
taint: 0 -> 0                                        ★ 与未签名路径同样不 taint
```

⇒ ★★★ **同一个内核、同一份 `.ko` 源码、同一固件 Secure Boot 状态下，
唯一变量是「是否用已注册的 MOK 签名」⇒ 两个方向的实测数据都齐了。**

⇒★ **taint 判别器再次成立**：固件级 SB 路径下
「未签名被拒」与「签名成功加载」**taint 都是 0**，
**taint 不能用来区分这两者**（它只能区分固件级 vs 运行期强制，见 §六之三6.6.4）。

#### 6.6.6.4 ★ `mokutil --import` 的 expect 式交互（自动化必读）

`mokutil --import` 走 `getpass()` 读 **`/dev/tty`**；在无 TTY 的自动化通道里
**管道喂口令无效**，且会遇到**同一个 stdin 被两个交互方争抢**：

| 现象 | 真因 |
|---|---|
| `password should be 1~256 characters`（口令明明正确） | ★ **`sudo -S` 把stdin 抽干**，`mokutil` 的 `getpass` 拿到**空串** |
| `sudo: interactive authentication is required` | ★ **`sudo` 凭证缓存按 tty 隔离**，跨 exec 通道 `-v` + `-n` 无效 |

**正解 = expect 语义**（开真pty，**等提示符出现再发口令**，逐次应答）：

```text
[sudo] Password:        -> <root口令>
input password:         -> <MOK 口令>
input password again:   -> <MOK 口令>     ★ 第二次的提示符措辞与第一次不同
```

★ 三条必须遵守：
1. ★★ **等待提示符再发**，不要一次把多行全灌进去（会被前一交互方消费）；
2. ★★ **第二次确认的提示符措辞常与第一次不同**（`password` vs `password again`），
   匹配串写太短会漏轮次；
3. ★★ **交互对象要分清**：本命令索要的是 **MOK 口令**，不是 root 口令。

⇒ 导入成功的判据**不能只看回执**（回执成功 ≠ 内容写入），须三查：
`MokNew` hex 与证书 DER 的**包含关系 FOUND** + `mokutil --list-new`（**需 root**）+
`mokutil --test-key` 报 `already in the enrollment request`。

#### 6.6.6.5 ⚠️ 环境限制（本轮未能验证的项，如实声明）

**现象**：`insmod` 成功后 SSH 连接被强制关闭，22 端口不通。

**取证过程（方法本身可复用）**

```bash
# ★ 零交互抓屏：SSH 已死时仍能拿到画面（走宿主通道）
#   语法：captureScreen后接 vmx，再接输出文件；且必须带 -T ws -gu <user> -gp <pass>
vmrun -T ws -gu <user> -gp <pass> captureScreen "<VMX>" "<OUT.png>"
#   ⇒ 屏幕显示登录提示 ⇒ 系统已重启，不是 hang
```

**根因（`journalctl -b -1 -k` 权威取证）**

```text
kernel: vmw_vmci 0000:00:07.7: MMIO register access is available
kernel: vmw_vmci 0000:00:07.7: Using capabilities 0x3c
kernel: watchdog: BUG: soft lockup - CPU#0 stuck for 26s! [systemd:1]   ← 26/52/78/104s 递增
kernel: Call Trace: ... srso_alias_return_thunk ...
kernel: irq 16: nobody cared ... vmw_irq_handler [vmwgfx] threaded ...
kernel: Disabling IRQ #16
kernel: KHO: Failed to reserve lowmem scratch buffer
kernel: [Firmware Bug]: the BIOS has corrupted hw-PMU resources (MSR c0010000 is 530076)
kernel: piix4_smbus: SMBus base address uninitialized - upgrade BIOS or use force_addr=
kdump-tools: saved vmcore in /var/crash/<时间戳>（dump 约 80 MB）
```

★ **判读要点（三条，缺一不可）**

1. ★★★ **时间戳早于 `insmod`** ⇒ **与签名机制无关**；
2. ★★★ 崩点紧跟 **`vmw_vmci` MMIO register access** ⇒ **虚拟化层兼容性问题**，
   同批还有 `vmwgfx` IRQ16 挂死、hw-PMU 资源被 BIOS 破坏；
3. ★★ **kdump 后 `dmesg` 为空是真实现象**（真值在 `journalctl -k`）
   ⇒ 不要把「`dmesg | wc -l` = 0」读成「内核没启动」。

⇒ ★★ **口径声明**：本环境在 SB + lockdown 下**每次启动都可能软锁死**
（已发生 4 次），此前能进 OS 属侥幸。
⇒ **「签名模块加载后系统长期稳定运行」这一项无法在本环境验证**，
属**环境限制**，**不是机制失败**。**禁止**把它写成「签名机制有问题」。

⇒ ★★顺带两条通用坑：
- **kdump 会清空 `/tmp`**（tmpfs）⇒ 工装与产物一律放**持久目录**；
- **`insmod`/写文件被中断会留 0 字节文件** ⇒ 每次重签前先 `rm -f`，
  且**签完必独立断言**「size > 阈值」且「`signer` 字段存在」（**不信退出码**）。

---


---

## 七、取证侧的处置建议

1. ★ **对「重要进程的 maps」做逐行内容比对**（而非行数/地址集合），字段含**路径列**。
2. ★ 若发现某区间行**没有路径**，用 `offsetof` 探针核验其 `vm_file` 是否被置 NULL（这是**唯一能直接证实**的方法）。
3. ★ 对**同名库/文件在不同进程间的出现次数做交叉**：某一进程缺失而其他进程正常 ⇒ 重点怀疑。
4. ★ **不要指望文件系统侧的证据**：`lsof`/`/proc/<pid>/exe`/文件时间线在 `vm_file` 被置 NULL 后同样不可靠。
5. ★ 内存侧证据（`AVML`/LiME 采集的 `/proc/<pid>/maps` 快照）是**独立的第二来源**，可交叉验证。

---

## 八、能力边界（★ 必须随结论一起给出）

| 项 | 状态 |
|---|---|
| 本包**能**给出 | 内核态自隐藏的**机制模型**、**可复现的测量方法**、**取证判据** |
| 本包**能**给出<br>（★ v1.31.94 新增） | ★★★ **固件级 Secure Boot 强制下的未签名 LKM 硬拒绝真阳性**（Ubuntu 26.04/ kernel 7.0.0-30 实测）：`.vmx` 开启 `uefi.secureBoot.enabled=TRUE` ⇒ `sig_enforce` 由 `N` 翻`Y`、`lockdown` 由 `none` 升 `integrity`，未签名 `.ko` 得`Key was rejected by service` + `Loading of unsigned module is rejected` 两独立证据面，反向验证 4 面全 0、taint 保持 0。**无需重编内核**（`CONFIG_LOCK_DOWN_IN_SECURE_BOOT=y` 即足够）。见 §六之三 |
| 本包**能**给出<br>（★ v1.31.95 新增） | ★★★ **自签 MOK 正向对照**（同机同源码唯一变量是「是否签名」）：`mokutil --test-key` → `is already enrolled`、`--list-enrolled` key 数 **1→2**、`MokListRT` **1128→2071 B** 且含我方 DER、`journalctl -k` 见 `Loaded X.509 cert 'SecurityIR-Lab: IR-L1-Test-Key'`（**跨重启存活**）；`sign-file sha512` 签名后 **`insmod` RC=0 加载成功**、**taint 保持 0**。⇒ **未签名被拒**与**签名可通过**两方向均有实测数据。见 §六之三 6.6.6 |
| 本包**仍不能**给出 | ⚠️ **「签名模块加载后系统长期稳定运行」** —— 本环境（VMware 虚机 + SB + lockdown）**每次启动都可能软锁死 panic**（`vmw_vmci` MMIO 访问后立刻 `soft lockup`，**时间戳早于 `insmod`，与签名机制无关**），已发生 4 次。⇒ 该项属**环境限制**、**非机制失败**，**不得**写成「签名机制有问题」|
| 跨内核外推 | ★★ **已覆盖三内核**（3.10 / 4.19 / 7.0，偏移与 API 逐项实测，见 §六之二）。★ **仍禁止外推到这三者之外**：其他内核必须先跑 `vma_offcomp` 实测偏移，不得沿用本表任何数字 |
| 跨发行版外推 | ★ **禁止**：3.10 上已实测存在发行版间误报差异（同手法在 CentOS 7.9 与麒麟上误报数不同）；且 7.0 上反向判据可能**根本不可适用**（静态链接 ⇒无 libc 映射） |

---

## 九、相关文件

| 文件 | 关系 |
|---|---|
| `capability-boundaries.md` | LKM/rootkit 能力边界与未覆盖声明 |
| `linux-cookbook-errata.md` | E-11「proc/ps 比对只算单向」← 本文件是其展开 |
| `true-positive-recall-kernel7.md` | 跨内核真阳性召回（S4 判据） |
| `linux-ir-checklist.md` | 主机分诊流程 |

---

## 判据接线：模块签名强制下的两种结局（v2.9.25 · V-59 / V-291）

> 本章补「内核模块签名」这一面的**开关位置**与**三个工具坑**。

### 签名强制的开关换位置了（V-59）

内核模块签名强制在不同发行版/内核上，**开关位置不一样**（V-59）——
按旧位置去查会得出「未强制」的错结论。⇒ 判「这台机器允不允许加载未签名模块」,
要按发行版核实**实际生效的那个开关**，而不是 `CONFIG_MODULE_SIG_FORCE` 一个配置项。

### 三坑：`sbsign` 不支持 `.ko`、算法须读内核配置、`Invalid parameters` 不是签名失败（V-291）

- **`sbsign` 不能直接签 `.ko`**（它是给 PE 格式用的）⇒ 用它签模块会报格式错,
  但这**不说明模块不能被签**；
- **哈希算法要读内核配置**，硬编码会签出「看起来成功但加载失败」的模块；
- **`Invalid parameters` 多数不是签名问题**，而是模块参数/版本魔法不匹配。

⇒ 报「签名导致加载失败」前，先把这三条的排除动作做完。

---

## 附：能力映射（表 A）

> **这是索引，不新增判据**：按「能力」查手册时，先在这里定位到对应 V 编号，
> 再到正文找该编号的落点（v2.9.27 起非豁免判据均已在正文写出编号）。
> 本节的 A 编号由表 A 的「能力 ↔ 判据」对照反推，**不含任何新结论**。

- **A4** → V-59 · **A32** → V-110
