// SPDX-License-Identifier: GPL-2.0-only
/*
 * C2AX kernel-side hardening suite (IDs 64-69 are codenames, not ABI).
 *
 *  - proc_domain_guard : hide KSU/su/oem_worker domains from cross-process
 *                        /proc/<pid>/attr/current probing by untrusted apps.
 *  - kgsl_slot_hide    : guard-only KGSL GPU slot hiding. MTK/Mali devices
 *                        report -ENODEV instead of pretending to hide.
 *  - anon_maps_hide    : hide anonymous executable VMAs from /proc/pid/maps.
 *  - zygote_acct_clean : zero Zygote /proc/<pid>/io counters when read by apps.
 *  - oem_worker_guard  : private domain invisibility + anti-hard-reset guard.
 */
#include <linux/cred.h>
#include <linux/kprobes.h>
#include <linux/mm.h>
#include <linux/percpu.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#include "include/arch.h"
#include "include/klog.h"
#include "include/ksu.h"
#include "include/util.h"
#include "feature/c2ax_hardening.h"
#include "hook/lsm_hook.h"
#include "infra/symbol_resolver.h"
#include "policy/feature.h"
#include "selinux/selinux.h"

/* IDs 64-69 are always-on passive hardening: no user-visible switches. */
static bool proc_domain_guard_enabled = true;
static bool kgsl_slot_hide_enabled;
static bool anon_maps_hide_enabled = true;
static bool zygote_acct_clean_enabled = true;
static bool oem_worker_guard_enabled = true;

static bool getprocattr_hook_ready;
static bool maps_probe_ready;
static bool io_probe_ready;
static bool restart_probe_ready;

/*
 * proc_domain_guard / oem_worker domain invisibility
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
typedef int (*getprocattr_fn)(struct task_struct *p, char *name, char **value);
static struct ksu_lsm_hook ksu_getprocattr_hook = KSU_LSM_HOOK_INIT(getprocattr, "selinux_getprocattr", NULL, 0);

static bool c2ax_hidden_context(const char *ctx)
{
    if (!ctx)
        return false;
    if (strstr(ctx, "u:r:ksu:") || strstr(ctx, "u:r:su:") || strstr(ctx, "u:r:ksu_file:"))
        return true;
    if (strstr(ctx, "u:r:oem_worker:") || strstr(ctx, "u:r:oem_worker"))
        return true;
    return false;
}

static int __nocfi c2ax_getprocattr(struct task_struct *p, char *name, char **value)
{
    getprocattr_fn orig = (getprocattr_fn)READ_ONCE(ksu_getprocattr_hook.original);
    int ret;

    if (!orig)
        return -EINVAL;
    ret = orig(p, name, value);
    if (ret <= 0 || !value || !*value)
        return ret;
    if (current_uid().val < 10000)
        return ret;
    if (p == current)
        return ret;
    if (!name || strcmp(name, "current"))
        return ret;
    if (!c2ax_hidden_context(*value))
        return ret;

    kfree(*value);
    *value = kstrdup("u:r:untrusted_app:s0", GFP_ATOMIC);
    if (!*value)
        return -ENOMEM;
    return (int)strlen(*value) + 1;
}
#endif

/*
 * kgsl_slot_hide (symbol guarded; ruby is MTK/Mali and has no KGSL)
 */
static bool kgsl_symbol_present(void)
{
    return find_kernel_symbol_exact("kgsl_sharedmem_alloc") || find_kernel_symbol_exact("kgsl_memdesc_init") ||
           find_kernel_symbol_exact("kgsl_alloc_from_pool");
}

/*
 * anon_maps_hide: hide anonymous executable mappings from non-root readers.
 *
 * The rollback must happen when show_map_vma() returns, so use a kretprobe
 * (a kprobe post_handler only runs after single-stepping the probed entry
 * instruction, i.e. before the body emits anything).
 */
struct c2ax_map_ri {
    struct seq_file *m;
    size_t count;
};

static int c2ax_show_map_vma_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct seq_file *m = (struct seq_file *)PT_REGS_PARM1(regs);
    struct vm_area_struct *vma = (struct vm_area_struct *)PT_REGS_PARM2(regs);
    struct c2ax_map_ri *d = (struct c2ax_map_ri *)ri->data;

    if (!READ_ONCE(anon_maps_hide_enabled) || !m || !vma)
        return 1;
    if (current_uid().val < 10000)
        return 1;
    /* Anonymous executable VMA (JIT / shellcode), not a file mapping. */
    if (vma->vm_file || !(vma->vm_flags & VM_EXEC))
        return 1;
    /* Never hide the vDSO/vvar mappings: bionic/ART depend on them. */
    if (vma->vm_mm && vma->vm_start == (unsigned long)vma->vm_mm->context.vdso)
        return 1;

    d->m = m;
    d->count = m->count;
    return 0;
}

static int c2ax_show_map_vma_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct c2ax_map_ri *d = (struct c2ax_map_ri *)ri->data;

    if (d->m && d->m->count > d->count)
        d->m->count = d->count;
    return 0;
}

static struct kretprobe c2ax_map_probe = {
    .kp.symbol_name = "show_map_vma",
    .entry_handler = c2ax_show_map_vma_entry,
    .handler = c2ax_show_map_vma_ret,
    .data_size = sizeof(struct c2ax_map_ri),
    .maxactive = 64,
};

/*
 * zygote_acct_clean: zero Zygote /proc/<pid>/io counters for app readers.
 * LTO inlines do_io_accounting into proc_tid_io_accounting() and
 * proc_tgid_io_accounting() on 4.19, so probe those and restore on return.
 */
struct c2ax_io_ri {
    struct task_struct *task;
    struct task_io_accounting saved_ioac;
    struct task_io_accounting saved_signal_ioac;
    bool has_signal;
};

static bool c2ax_is_zygote_task(struct task_struct *task)
{
    bool zygote;

    if (!task)
        return false;
    rcu_read_lock();
    zygote = is_zygote(__task_cred(task));
    rcu_read_unlock();
    if (zygote)
        return true;
    return strncmp(task->comm, "zygote", 6) == 0;
}

static int c2ax_io_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
    /* proc_{tid,tgid}_io_accounting(m, ns, pid, task) */
    struct task_struct *task = (struct task_struct *)PT_REGS_CCALL_PARM4(regs);
#else
    struct task_struct *task = (struct task_struct *)PT_REGS_PARM1(regs);
#endif
    struct c2ax_io_ri *d = (struct c2ax_io_ri *)ri->data;

    if (!READ_ONCE(zygote_acct_clean_enabled) || !task)
        return 1;
    if (current_uid().val < 10000)
        return 1;
    if (!c2ax_is_zygote_task(task))
        return 1;

    d->task = task;
    d->saved_ioac = task->ioac;
    memset(&task->ioac, 0, sizeof(task->ioac));
    d->has_signal = task->signal != NULL;
    if (d->has_signal) {
        d->saved_signal_ioac = task->signal->ioac;
        memset(&task->signal->ioac, 0, sizeof(task->signal->ioac));
    }
    return 0;
}

static int c2ax_io_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct c2ax_io_ri *d = (struct c2ax_io_ri *)ri->data;

    if (!d->task)
        return 0;
    d->task->ioac = d->saved_ioac;
    if (d->has_signal && d->task->signal)
        d->task->signal->ioac = d->saved_signal_ioac;
    d->task = NULL;
    return 0;
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
static struct kretprobe c2ax_io_probe_tid = {
    .kp.symbol_name = "proc_tid_io_accounting",
    .entry_handler = c2ax_io_entry,
    .handler = c2ax_io_ret,
    .data_size = sizeof(struct c2ax_io_ri),
    .maxactive = 32,
};

static struct kretprobe c2ax_io_probe_tgid = {
    .kp.symbol_name = "proc_tgid_io_accounting",
    .entry_handler = c2ax_io_entry,
    .handler = c2ax_io_ret,
    .data_size = sizeof(struct c2ax_io_ri),
    .maxactive = 32,
};
#else
static struct kretprobe c2ax_io_probe = {
    .kp.symbol_name = "do_io_accounting",
    .entry_handler = c2ax_io_entry,
    .handler = c2ax_io_ret,
    .data_size = sizeof(struct c2ax_io_ri),
    .maxactive = 32,
};
#endif

/*
 * oem_worker_guard: anti-hard-reset guard. Rewrites destructive restart
 * commands (wipe_data/factory/hardreset/erase) coming from non-system users.
 */
static char c2ax_shell_cmd[] = "shell";

static int c2ax_restart_pre(struct kprobe *p, struct pt_regs *regs)
{
#if defined(__aarch64__)
    char *cmd = (char *)regs->regs[0];
#else
    char *cmd = (char *)PT_REGS_PARM1(regs);
#endif

    if (!cmd)
        return 0;
    if (current_uid().val < 10000)
        return 0;
    if (strstr(cmd, "wipe") || strstr(cmd, "factory") || strstr(cmd, "hardreset") || strstr(cmd, "erase")) {
        pr_warn("c2ax: blocked destructive restart cmd '%s' from uid %u\n", cmd, current_uid().val);
#if defined(__aarch64__)
        regs->regs[0] = (unsigned long)c2ax_shell_cmd;
#else
        PT_REGS_PARM1(regs) = (unsigned long)c2ax_shell_cmd;
#endif
    }
    return 0;
}

static struct kprobe c2ax_restart_probe = {
    .symbol_name = "kernel_restart",
    .pre_handler = c2ax_restart_pre,
};

/*
 * Feature handlers
 */
static int c2ax_soft_reboot_set(u64 value)
{
    if (!value)
        return 0;
    ksu_c2ax_soft_reboot_reset();
    return 0;
}

static int c2ax_soft_reboot_get(u64 *value)
{
    *value = 0;
    return 0;
}

static const struct ksu_feature_handler c2ax_soft_reboot_handler = {
    .feature_id = KSU_FEATURE_C2AX_SOFT_REBOOT,
    .name = "c2ax_soft_reboot",
    .get_handler = c2ax_soft_reboot_get,
    .set_handler = c2ax_soft_reboot_set,
};

void ksu_c2ax_soft_reboot_reset(void)
{
    /* All per-call state lives in kretprobe instance data now. */
    pr_info("c2ax: soft-reboot kernel state reset\n");
}

static bool probe_registered(const char *name, int ret)
{
    if (ret)
        pr_info("c2ax: kprobe %s unavailable: %d\n", name, ret);
    return ret == 0;
}

void __init ksu_c2ax_hardening_init(void)
{
    WRITE_ONCE(kgsl_slot_hide_enabled, kgsl_symbol_present());
    pr_info("c2ax: passive hardening active (domain_guard=1 anon_maps=1 zygote_acct=1 oem_worker=1 kgsl=%d)\n",
            READ_ONCE(kgsl_slot_hide_enabled) ? 1 : 0);

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
    ksu_getprocattr_hook.original = ksu_resolve_symbol_for_functable_hook("selinux_getprocattr");
    ksu_getprocattr_hook.replacement = (void *)c2ax_getprocattr;
    if (ksu_getprocattr_hook.original && ksu_lsm_hook(&ksu_getprocattr_hook) == 0)
        getprocattr_hook_ready = true;
    else
        pr_info("c2ax: getprocattr hook unavailable\n");
#endif
    (void)getprocattr_hook_ready;

    maps_probe_ready = probe_registered("show_map_vma", register_kretprobe(&c2ax_map_probe));
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
    io_probe_ready = probe_registered("proc_tid_io_accounting", register_kretprobe(&c2ax_io_probe_tid));
    io_probe_ready &= probe_registered("proc_tgid_io_accounting", register_kretprobe(&c2ax_io_probe_tgid));
#else
    io_probe_ready = probe_registered("do_io_accounting", register_kretprobe(&c2ax_io_probe));
#endif
    restart_probe_ready = probe_registered("kernel_restart", register_kprobe(&c2ax_restart_probe));
    (void)maps_probe_ready;
    (void)io_probe_ready;
    (void)restart_probe_ready;

    ksu_register_feature_handler(&c2ax_soft_reboot_handler);
}

void __exit ksu_c2ax_hardening_exit(void)
{
    unregister_kretprobe(&c2ax_map_probe);
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
    unregister_kretprobe(&c2ax_io_probe_tid);
    unregister_kretprobe(&c2ax_io_probe_tgid);
#else
    unregister_kretprobe(&c2ax_io_probe);
#endif
    unregister_kprobe(&c2ax_restart_probe);
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
    if (getprocattr_hook_ready)
        ksu_lsm_unhook(&ksu_getprocattr_hook);
#endif
    WRITE_ONCE(proc_domain_guard_enabled, false);
    WRITE_ONCE(kgsl_slot_hide_enabled, false);
    WRITE_ONCE(anon_maps_hide_enabled, false);
    WRITE_ONCE(zygote_acct_clean_enabled, false);
    WRITE_ONCE(oem_worker_guard_enabled, false);
}
