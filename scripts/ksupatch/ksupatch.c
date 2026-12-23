// SPDX-License-Identifier: GPL-2.0-only
/*
 * ksupatch: small companion kprobe module for the Samsung EZK4
 * KernelSU (no-patch-text) late-load setup.
 *
 * Two jobs (each can be disabled via module param for staged testing):
 *
 * 1. enable_selinux=1
 *    selinux_hide in the loaded kernelsu.ko cannot patch function pointers
 *    (CONFIG_KSU_SAMSUNG_NO_PATCH_TEXT makes ksu_patch_text() fail with
 *    -EOPNOTSUPP). Switch its selinuxfs handlers to kprobe-based entry
 *    redirection and call the helpers that already live in kernelsu.ko:
 *      - sel_open_handle_status  -> serve a stock-looking status page
 *      - sel_write_access        -> my_write_access (backup_sepolicy)
 *      - sel_write_context       -> my_write_context (backup_sepolicy)
 *      - selinux_setprocattr     -> my_setprocattr for name=="current"
 *
 * 2. enable_timing=1
 *    The active community ksud's kernelsu.ko puts kprobes on newfstatat /
 *    faccessat but not on statx / faccessat2, so newfstatat:statx timing
 *    ratio leaks KSU presence. Add equal-cost dummy kprobes on the baseline
 *    syscalls so both sides of the ratio include kprobe overhead.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/gfp.h>
#include <linux/string.h>
#include <linux/errno.h>
#include <linux/kobject.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <asm/ptrace.h>

static bool enable_selinux = true;
module_param(enable_selinux, bool, 0);
MODULE_PARM_DESC(enable_selinux, "redirect selinuxfs handlers to kernelsu helpers");

static bool enable_timing = true;
module_param(enable_timing, bool, 0);
MODULE_PARM_DESC(enable_timing, "add dummy kprobes on statx/faccessat2");

static bool enable_hide = true;
module_param(enable_hide, bool, 0);
MODULE_PARM_DESC(enable_hide, "hide ksupatch/kernelsu from /proc/modules and /proc/kallsyms for app uids");

/* Link-time addresses from the target vmlinux.elf (F956BXXS4EZK4). Runtime
 * base is derived from &register_kprobe minus its link-time address, so this
 * survives KASLR even if the slide changes. */
#define LINK_register_kprobe  0xffffffc0081d4d48UL
#define LINK_m_show           0xffffffc00817d5bcUL /* kernel/module/procfs.c */
#define LINK_s_show           0xffffffc0081a9440UL /* kernel/kallsyms.c */

#define OFF_MOD_LIST          0x8
#define OFF_MOD_NAME          0x18
#define OFF_SEQ_PRIVATE       0x80   /* struct seq_file::private */
#define OFF_ITER_MODULE_NAME  565    /* struct kallsym_iter (v6.1, 632 bytes) */
#define MODULE_NAME_MAX       56

/* Helpers provided by the loaded kernelsu module (static symbols, found via
 * /proc/kallsyms by the user-space loader and patched to SHN_ABS). */
extern ssize_t my_write_context(struct file *file, char *buf, size_t size);
extern ssize_t my_write_access(struct file *file, char *buf, size_t size);
extern int my_setprocattr(const char *name, void *value, size_t size);
/* Page that kernelsu's initialize_fake_status() filled with stock-like values. */
extern struct page *fake_status;
/* kernelsu's snapshot of the policy as loaded by init, before KSU types/rules
 * were added (struct selinux_policy *backup_sepolicy in selinux/rules.c). */
extern void *backup_sepolicy;
/* vmlinux export: int security_read_policy(struct selinux_state *state,
 *                     void **data, size_t *len)
 * NOTE (verified on vmlinux.elf of F956BXXS4EZK4): the first argument is the
 * *state*, and the function does `pol = state->policy` (offset 0x50), reads
 * pol->policydb.len (policy+0x248), vmalloc_user()s it and policydb_write()s
 * it. Passing a struct selinux_policy * here dereferences garbage -> panic. */
extern int security_read_policy(void *state, void **data, size_t *len);

/* Proxy for struct selinux_state (BTF: size 136, policy at byte offset 80,
 * policy_mutex at 88). Only the policy field is read by security_read_policy(),
 * so a zeroed stack copy with policy pointed at backup_sepolicy is enough. */
struct kp_proxy_selinux_state {
    u8 pad0[80];
    void *policy;
    u8 pad1[48];
};

/* Same layout as struct selinux_kernel_status (Linux 6.1, arm64). */
struct kp_selinux_status {
    u32 version;
    u32 sequence;
    u8 enforcing;
    u8 pad0[3];
    u32 policyload;
    u8 deny_unknown;
    u8 pad1[3];
};

static struct page *kp_status_page;
static struct page *kp_own_status_page;

/* ---------- selinuxfs status open ---------- */

static int __nocfi kp_sel_open_status(struct inode *inode, struct file *filp)
{
    (void)inode;
    filp->private_data = kp_status_page;
    return 0;
}

static int kp_sel_open_pre(struct kprobe *p, struct pt_regs *regs)
{
    (void)p;
    if (!kp_status_page || current_uid().val < 10000)
        return 0;
    instruction_pointer_set(regs, (unsigned long)kp_sel_open_status);
    return 1;
}

/* ---------- selinuxfs access / context write ---------- */

static int kp_sel_access_pre(struct kprobe *p, struct pt_regs *regs)
{
    (void)p;
    if (current_uid().val < 10000)
        return 0;
    instruction_pointer_set(regs, (unsigned long)my_write_access);
    return 1;
}

static int kp_sel_context_pre(struct kprobe *p, struct pt_regs *regs)
{
    (void)p;
    if (current_uid().val < 10000)
        return 0;
    instruction_pointer_set(regs, (unsigned long)my_write_context);
    return 1;
}

/* ---------- /sys/fs/selinux/policy (binary policy read) ---------- */

static void *kp_stock_policy;
static size_t kp_stock_policy_len;
static DEFINE_MUTEX(kp_stock_policy_lock);

static int kp_build_stock_policy(void)
{
    struct kp_proxy_selinux_state st;
    void *pol, *data = NULL;
    size_t len = 0;
    int ret;

    pol = READ_ONCE(backup_sepolicy);
    if (!pol)
        return -ENOENT;
    memset(&st, 0, sizeof(st));
    st.policy = pol;
    ret = security_read_policy(&st, &data, &len);
    if (ret) {
        if (data)
            vfree(data);
        pr_err("ksupatch: security_read_policy(backup) failed: %d\n", ret);
        return ret;
    }
    if (!data || !len) {
        if (data)
            vfree(data);
        return -ENOMEM;
    }
    kp_stock_policy = data;
    kp_stock_policy_len = len;
    pr_info("ksupatch: stock policy snapshot %zu bytes\n", len);
    return 0;
}

/* Layout of what sel_open_policy() stores in file->private_data and what
 * sel_read_policy() / sel_release_policy() expect (verified on vmlinux.elf):
 *   [0] = u64 len, [8] = void *data  (vmalloc'ed, vfree()d on release) */
struct kp_policy_buf {
    size_t len;
    void *data;
};

static int __nocfi kp_sel_open_policy(struct inode *inode, struct file *filp)
{
    struct kp_policy_buf *b;
    void *copy;
    int ret;

    if (!READ_ONCE(kp_stock_policy)) {
        mutex_lock(&kp_stock_policy_lock);
        if (!kp_stock_policy) {
            ret = kp_build_stock_policy();
            if (ret) {
                mutex_unlock(&kp_stock_policy_lock);
                return ret;
            }
        }
        mutex_unlock(&kp_stock_policy_lock);
    }

    b = kzalloc(sizeof(*b), GFP_KERNEL);
    if (!b)
        return -ENOMEM;
    copy = vmalloc(kp_stock_policy_len);
    if (!copy) {
        kfree(b);
        return -ENOMEM;
    }
    memcpy(copy, kp_stock_policy, kp_stock_policy_len);
    b->len = kp_stock_policy_len;
    b->data = copy;
    filp->private_data = b;
    if (inode)
        i_size_write(inode, (loff_t)b->len);
    return 0;
}

/* ---------- selinux_setprocattr ---------- */

static int kp_sel_setproc_pre(struct kprobe *p, struct pt_regs *regs)
{
    const char *name;

    (void)p;
    if (current_uid().val < 10000)
        return 0;
    name = (const char *)regs->regs[0];
    if (!name || strcmp(name, "current"))
        return 0;
    instruction_pointer_set(regs, (unsigned long)my_setprocattr);
    return 1;
}

static int kp_sel_open_policy_pre(struct kprobe *p, struct pt_regs *regs)
{
    (void)p;
    if (current_uid().val < 10000)
        return 0;
    if (!regs->regs[1])
        return 0;
    instruction_pointer_set(regs, (unsigned long)kp_sel_open_policy);
    return 1;
}

/* ---------- timing equalizer for statx / faccessat2 ---------- */

static volatile u32 kp_timing_sink;

static int kp_statx_pre(struct kprobe *p, struct pt_regs *regs)
{
    (void)p;
    (void)regs;
    /* mirror the cheap work the sucompat pre-handlers do on the
     * newfstatat/faccessat side so the two syscall timings stay balanced */
    kp_timing_sink += current_uid().val + 1;
    return 0;
}

static int kp_faccessat2_pre(struct kprobe *p, struct pt_regs *regs)
{
    (void)p;
    (void)regs;
    kp_timing_sink += current_uid().val + 1;
    return 0;
}

/* ---------- hide module list / kallsyms from app uids ---------- */

static bool kp_hidden_mod(const char *n)
{
    return !strcmp(n, "ksupatch") || !strcmp(n, "kernelsu");
}

static int kp_modshow_pre(struct kprobe *p, struct pt_regs *regs)
{
    const char *name;
    unsigned long node;

    (void)p;
    if (current_uid().val < 10000)
        return 0;
    /* m_show(m, p): p points at struct module::list (offset 8) */
    node = regs->regs[1];
    if (!node)
        return 0;
    name = (const char *)(node - OFF_MOD_LIST + OFF_MOD_NAME);
    if (!kp_hidden_mod(name))
        return 0;
    /* skip the original m_show(): return 0 directly */
    regs->regs[0] = 0;
    instruction_pointer_set(regs, regs->regs[30]);
    return 1;
}

static int kp_ksymshow_pre(struct kprobe *p, struct pt_regs *regs)
{
    void *iter;
    const char *modname;

    (void)p;
    if (current_uid().val < 10000)
        return 0;
    /* s_show(struct seq_file *m, void *p): iter = m->private */
    if (!regs->regs[0])
        return 0;
    iter = READ_ONCE(*(void **)(regs->regs[0] + OFF_SEQ_PRIVATE));
    if (!iter)
        return 0;
    modname = (const char *)iter + OFF_ITER_MODULE_NAME;
    if (modname[0] != 'k')
        return 0;
    if (strncmp(modname, "ksupatch", MODULE_NAME_MAX) &&
        strncmp(modname, "kernelsu", MODULE_NAME_MAX))
        return 0;
    /* skip printing this symbol */
    regs->regs[0] = 0;
    instruction_pointer_set(regs, regs->regs[30]);
    return 1;
}

static struct kprobe kp_modshow = {
    .pre_handler = kp_modshow_pre,
};
static struct kprobe kp_ksymshow = {
    .pre_handler = kp_ksymshow_pre,
};

/* ---------- probe definitions and init/exit ---------- */

static struct kprobe kp_sel_open = {
    .symbol_name = "sel_open_handle_status",
    .pre_handler = kp_sel_open_pre,
};
static struct kprobe kp_sel_access = {
    .symbol_name = "sel_write_access",
    .pre_handler = kp_sel_access_pre,
};
static struct kprobe kp_sel_context = {
    .symbol_name = "sel_write_context",
    .pre_handler = kp_sel_context_pre,
};
static struct kprobe kp_sel_setproc = {
    .symbol_name = "selinux_setprocattr",
    .pre_handler = kp_sel_setproc_pre,
};
static struct kprobe kp_sel_policy = {
    .symbol_name = "sel_open_policy",
    .pre_handler = kp_sel_open_policy_pre,
};
static struct kprobe kp_statx = {
    .symbol_name = "__arm64_sys_statx",
    .pre_handler = kp_statx_pre,
};
static struct kprobe kp_faccessat2 = {
    .symbol_name = "__arm64_sys_faccessat2",
    .pre_handler = kp_faccessat2_pre,
};

static bool open_ok, access_hooked, context_ok, setproc_ok, policy_ok, statx_ok, faccessat2_ok;
static bool modshow_ok, ksymshow_ok;

static int reg_one(struct kprobe *kp, const char *label)
{
    int ret = register_kprobe(kp);

    if (ret)
        pr_err("ksupatch: register %s failed: %d\n", label, ret);
    else
        pr_info("ksupatch: registered %s at %px\n", label, kp->addr);
    return ret;
}

static int __init ksupatch_init(void)
{
    int ok = 0;

    pr_info("ksupatch: init selinux=%d timing=%d hide=%d\n", enable_selinux, enable_timing, enable_hide);

    if (enable_timing) {
        if (!reg_one(&kp_statx, "statx")) {
            statx_ok = true;
            ok++;
        }
        if (!reg_one(&kp_faccessat2, "faccessat2")) {
            faccessat2_ok = true;
            ok++;
        }
    }

    if (enable_hide) {
        unsigned long slide = (unsigned long)&register_kprobe - LINK_register_kprobe;

        kp_modshow.addr = (kprobe_opcode_t *)(LINK_m_show + slide);
        if (!reg_one(&kp_modshow, "proc_modules_m_show")) {
            modshow_ok = true;
            ok++;
        }
        kp_ksymshow.addr = (kprobe_opcode_t *)(LINK_s_show + slide);
        if (!reg_one(&kp_ksymshow, "kallsyms_s_show")) {
            ksymshow_ok = true;
            ok++;
        }
    }

    if (enable_selinux) {
        struct kp_selinux_status *st;

        /* Prefer kernelsu's own fake_status: initialize_fake_status() already
         * chose the right stock-looking fields (version/enforcing/deny_unknown
         * copied from the real page, sequence/policyload forced to the
         * late-load stock sentinel). Fall back to a synthetic page. */
        kp_status_page = READ_ONCE(fake_status);
        if (kp_status_page) {
            pr_info("ksupatch: reusing kernelsu fake_status page %px\n", kp_status_page);
        } else {
            kp_own_status_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
            if (!kp_own_status_page) {
                pr_err("ksupatch: alloc_page failed\n");
                goto err;
            }
            st = page_address(kp_own_status_page);
            /* Values a stock 6.1 status page is created with when the page is
             * allocated lazily after boot (sequence 0, policyload 0). */
            st->version = 1;
            st->sequence = 0;
            st->enforcing = 1;
            st->policyload = 0;
            st->deny_unknown = 1;
            kp_status_page = kp_own_status_page;
            pr_info("ksupatch: using synthetic status page %px\n", kp_status_page);
        }

        if (!reg_one(&kp_sel_open, "sel_open_handle_status")) {
            open_ok = true;
            ok++;
        }
        if (!reg_one(&kp_sel_access, "sel_write_access")) {
            access_hooked = true;
            ok++;
        }
        if (!reg_one(&kp_sel_context, "sel_write_context")) {
            context_ok = true;
            ok++;
        }
        if (!reg_one(&kp_sel_setproc, "selinux_setprocattr")) {
            setproc_ok = true;
            ok++;
        }
        if (!reg_one(&kp_sel_policy, "sel_open_policy")) {
            policy_ok = true;
            ok++;
        }
    }

    if (!ok) {
        pr_err("ksupatch: no probe registered\n");
        goto err;
    }

#ifdef MODULE
    /* Hide from /sys/module like the kernelsu module does. */
    kobject_del(&THIS_MODULE->mkobj.kobj);
#endif
    pr_info("ksupatch: loaded (%d probes)\n", ok);
    return 0;

err:
    if (open_ok)
        unregister_kprobe(&kp_sel_open);
    if (access_hooked)
        unregister_kprobe(&kp_sel_access);
    if (context_ok)
        unregister_kprobe(&kp_sel_context);
    if (setproc_ok)
        unregister_kprobe(&kp_sel_setproc);
    if (policy_ok)
        unregister_kprobe(&kp_sel_policy);
    if (statx_ok)
        unregister_kprobe(&kp_statx);
    if (faccessat2_ok)
        unregister_kprobe(&kp_faccessat2);
    if (modshow_ok)
        unregister_kprobe(&kp_modshow);
    if (ksymshow_ok)
        unregister_kprobe(&kp_ksymshow);
    if (kp_own_status_page) {
        __free_page(kp_own_status_page);
        kp_own_status_page = NULL;
    }
    kp_status_page = NULL;
    return -ENODEV;
}

static void __exit ksupatch_exit(void)
{
    if (open_ok)
        unregister_kprobe(&kp_sel_open);
    if (access_hooked)
        unregister_kprobe(&kp_sel_access);
    if (context_ok)
        unregister_kprobe(&kp_sel_context);
    if (setproc_ok)
        unregister_kprobe(&kp_sel_setproc);
    if (policy_ok)
        unregister_kprobe(&kp_sel_policy);
    if (statx_ok)
        unregister_kprobe(&kp_statx);
    if (faccessat2_ok)
        unregister_kprobe(&kp_faccessat2);
    if (modshow_ok)
        unregister_kprobe(&kp_modshow);
    if (ksymshow_ok)
        unregister_kprobe(&kp_ksymshow);
    if (kp_own_status_page) {
        __free_page(kp_own_status_page);
        kp_own_status_page = NULL;
    }
    kp_status_page = NULL;
    if (kp_stock_policy) {
        vfree(kp_stock_policy);
        kp_stock_policy = NULL;
        kp_stock_policy_len = 0;
    }
    pr_info("ksupatch: unloaded\n");
}

module_init(ksupatch_init);
module_exit(ksupatch_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("ksupatch");
MODULE_DESCRIPTION("KernelSU Samsung EZK4 companion kprobes");
