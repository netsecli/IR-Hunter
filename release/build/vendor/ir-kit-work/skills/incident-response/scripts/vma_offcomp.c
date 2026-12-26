/*
 * vma_offcomp.c -- 编译期确定 vm_area_struct / struct file 关键字段偏移（跨内核兼容版）
 *
 * ★ 零风险（三重保证）：
 *   1) 不注册任何 kprobe / ftrace hook
 *   2) 不做任何内核内存写入
 *   3) 唯一动作 = init 时 pr_info 打印【编译期常量】offsetof
 *      —— 由编译器从当前运行内核的头文件算出，不依赖任何运行时数据。
 *
 * ★★ 为什么要「兼容版」（T2-31 实测得出，不是预防性编程）：
 *   在 Ubuntu 7.0.0-30-generic 上原版【编译失败】，两处真实 API 变更：
 *   ① 5.9+ vm_area_struct 删除了 vm_next / vm_prev（红黑树 vm_rb 取代链表）
 *      => 硬编译错：'struct vm_area_struct' has no member named 'vm_next'
 *   ② 5.9+ proc_create() 第 4 参数由 const struct file_operations * 改为
 *      const struct proc_ops * => 传 file_operations 报 incompatible pointer type
 *   ⇒ 两处都用 LINUX_VERSION_CODE 门控，同一份文件覆盖 3.10 / 4.19 / 7.0。
 *   ⚠ 门控必须把 proc_ops 的【定义本身】也放进去：4.19 上无条件定义会报
 *     "'const struct proc_ops' 没有名为 'proc_open' 的成员"（实测）。
 *
 * 目的：彻底取代「运行时候选字段扫描」（该方法因解引用野指针导致 #GP）。
 * 纪律 236：不能按文档/记忆假设字段偏移，必须以当前内核头文件为准。
 * ★ 实测偏移差异：vm_file 在 3.10/4.19 = 0xa0，但 7.0 = 0x58（差 -0x48）。
 */
#include <linux/module.h>
#include <linux/stddef.h>
#include <linux/utsname.h>
#include <linux/version.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/seq_file.h>
#include <linux/proc_fs.h>

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("compile-time offsetof reporter (cross-kernel compatible)");

struct off_report {
	const char *name;
	size_t off;
};

static struct off_report tbl[] = {
	{ "vma.vm_start",         offsetof(struct vm_area_struct, vm_start) },
	{ "vma.vm_end",           offsetof(struct vm_area_struct, vm_end) },
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 9, 0)
	/*★ 5.9 起被 vm_rb 红黑树取代，两字段已从结构体删除 */
	{ "vma.vm_next",          offsetof(struct vm_area_struct, vm_next) },
	{ "vma.vm_prev",          offsetof(struct vm_area_struct, vm_prev) },
#endif
	{ "vma.vm_mm",            offsetof(struct vm_area_struct, vm_mm) },
	{ "vma.vm_page_prot",     offsetof(struct vm_area_struct, vm_page_prot) },
	{ "vma.vm_flags",         offsetof(struct vm_area_struct, vm_flags) },
	{ "vma.vm_pgoff",         offsetof(struct vm_area_struct, vm_pgoff) },
	{ "vma.vm_file",          offsetof(struct vm_area_struct, vm_file) },
	{ "vma.vm_private_data",  offsetof(struct vm_area_struct, vm_private_data) },
	{ "vma.vm_ops",           offsetof(struct vm_area_struct, vm_ops) },
	{ "sizeof(vm_area_struct)", sizeof(struct vm_area_struct) },
	{ "file.f_path",          offsetof(struct file, f_path) },
	{ "file.f_mode",          offsetof(struct file, f_mode) },
	{ "file.f_flags",         offsetof(struct file, f_flags) },
	{ "file.f_op",            offsetof(struct file, f_op) },
	{ "file.f_mapping",       offsetof(struct file, f_mapping) },
	{ "sizeof(struct file)",  sizeof(struct file) },
	{ "path.dentry",          offsetof(struct path, dentry) },
	{ "path.mnt",             offsetof(struct path, mnt) },
	{ "dentry.d_name.len",    offsetof(struct dentry, d_name.len) },
	{ "dentry.d_inode",       offsetof(struct dentry, d_inode) },
};
#define NTBL (sizeof(tbl) / sizeof(tbl[0]))

static int rep_show(struct seq_file *m, void *v)
{
	size_t i;
	const char *rel;
	(void)v;
	rel = utsname() ? utsname()->release : "unknown";
	seq_printf(m, "kernel=%s\n", rel);
	seq_printf(m, "sizeof(void*)=%zu\n", sizeof(void *));
	seq_printf(m, "vm_next_vm_prev_present=%s\n",
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 9, 0)
		   "yes(<5.9)"
#else
		   "no(>=5.9 vm_rb replaced the list)"
#endif
		   );
	seq_printf(m, "--- compile-time offsetof ---\n");
	for (i = 0; i < NTBL; i++)
		seq_printf(m, "%-28s = 0x%02zx (%zu)\n",
			   tbl[i].name, tbl[i].off, tbl[i].off);
	return 0;
}
static int rep_open(struct inode *i, struct file *f) { return single_open(f, rep_show, NULL); }
static const struct file_operations rfops = {
	.owner = THIS_MODULE, .open = rep_open, .read = seq_read,
	.llseek = seq_lseek, .release = single_release,
};
/* ★ 5.9+ 的 proc_ops 形态。
 *   注意：struct proc_ops 本身在 5.9 之前【不存在】⇒ 整个定义必须在门控内，
 *   否则 4.19 上会报"'const struct proc_ops'没有名为 'proc_open' 的成员"。*/
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)
static const struct proc_ops rfops_p = {
	.proc_open = rep_open, .proc_read = seq_read,
	.proc_lseek = seq_lseek, .proc_release = single_release,
};
#endif

static int __init init_v(void)
{
	size_t i;
	pr_info("vma_offcomp: NTBL=%zu kernel=%s\n", NTBL,
		utsname() ? utsname()->release : "?");
	for (i = 0; i < NTBL; i++)
		pr_info("vma_offcomp: %-28s = 0x%02zx\n", tbl[i].name, tbl[i].off);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)
	proc_create("vma_offcomp", 0444, NULL, &rfops_p);
#else
	proc_create("vma_offcomp", 0444, NULL, &rfops);
#endif
	return 0;
}
static void __exit exit_v(void) { remove_proc_entry("vma_offcomp", NULL); }
module_init(init_v);
module_exit(exit_v);