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
 *      - selinux_setprocattr     -> my_setprocattr for name=="current",
 *        kp_setprocattr_other (backup_sepolicy validation) for exec/fscreate/
 *        keycreate/sockcreate (closes Socket side-channel context leak)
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

/* 3. enable_root_hide=1
 *    The 12.5.5 CMCC app runs two independent root path scans at startup:
 *    the app process itself stat()s a RootBeer-style su path list with
 *    newfstatat(), and libDexHelper faccessat()s an extended su list.  On this
 *    temporary-root setup /system/bin/su really exists (served from /data via
 *    the hidden mount), so both scans would return success.  Shortcut the
 *    matching syscalls to -ENOENT for the configured app uid so the app sees
 *    a clean device, while su stays usable for root shells and allowlisted
 *    apps.
 */
static bool enable_root_hide = true;
module_param(enable_root_hide, bool, 0);
MODULE_PARM_DESC(enable_root_hide, "hide su/root paths from newfstatat/faccessat for hide_uid");

static int hide_uid = 10455;
module_param(hide_uid, int, 0);
MODULE_PARM_DESC(hide_uid, "app uid to hide root paths from (0 = all app uids >= 10000)");

static const char * const kp_hidden_paths[] = {
    "/system/bin/su", "/system/xbin/su", "/system/sbin/su",
    "/system/sd/xbin/su", "/system/bin/failsafe/su",
    "/system/bin/.ext/su", "/system/usr/we-need-root/su",
    "/sbin/su", "/su", "/su/bin/su", "/bin/su",
    "/data/local/su", "/data/local/bin/su", "/data/local/xbin/su",
    "/vendor/bin/su", "/vendor/xbin/su",
    "/system/bin/magisk", "/system/xbin/magisk", "/sbin/magisk",
    "/sbin/.core/mirror", "/sbin/.core/img", "/sbin/.core/db-0/magisk.db",
    "/data/local/ijm_su", "/data/local/bin/ijm_su", "/data/local/xbin/ijm_su",
    "/sbin/ijm_su", "/su/bin/ijm_su",
    "/system/bin/ijm_su", "/system/bin/.ext/ijm_su",
    "/system/bin/failsafe/ijm_su", "/system/sd/xbin/ijm_su",
    "/system/usr/we-need-root/ijm_su", "/system/xbin/ijm_su",
    "/system/app/Superuser.apk", "/system/app/SuperSU.apk",
    NULL
};

static bool kp_should_hide(void)
{
    uid_t uid = current_uid().val;

    if (hide_uid > 0)
        return uid == (uid_t)hide_uid;
    return uid >= 10000;
}

static bool kp_is_hidden_root_path(const char __user *filename)
{
    char buf[64];
    long n;
    int i;

    if (!filename)
        return false;
    n = strncpy_from_user_nofault(buf, filename, sizeof(buf));
    if (n <= 0 || n >= (long)sizeof(buf))
        return false;
    buf[sizeof(buf) - 1] = '\0';
    for (i = 0; kp_hidden_paths[i]; i++) {
        if (!strcmp(buf, kp_hidden_paths[i]))
            return true;
    }
    return false;
}

/* Redirect target for the syscall wrappers: same calling convention
 * (x0 = pointer to the syscall pt_regs), returns -ENOENT to invoke_syscall. */
static long __nocfi kp_fake_enoent(const struct pt_regs *uregs)
{
    (void)uregs;
    return -ENOENT;
}

/* The kprobe sits on __arm64_sys_*; its x0 is the user pt_regs pointer, and
 * syscall arg 2 (filename) lives in that struct's regs[1]. */
static bool kp_path_arg_is_hidden(struct pt_regs *probe_regs, bool *is_syscall)
{
    struct pt_regs *uregs;
    const char __user *filename;

    *is_syscall = false;
    if (!kp_should_hide())
        return false;
    uregs = (struct pt_regs *)probe_regs->regs[0];
    if (!uregs)
        return false;
    *is_syscall = true;
    filename = (const char __user *)uregs->regs[1];
    return kp_is_hidden_root_path(filename);
}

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
/* kernelsu selinux_hide.c helper: convert context against an explicit policy
 * (we pass backup_sepolicy, the pre-KSU policy snapshot). 8 args, all in
 * x0..x7 per AAPCS64. Symbol is present in /proc/kallsyms ([kernelsu]) and
 * resolved by koload like my_write_context. */
extern int security_context_to_sid_with_policy(void *policy, const char *scontext,
                                               u32 scontext_len, u32 *sid,
                                               u32 def_sid, gfp_t gfp_flags,
                                               u32 *orig_sid_p, int *orig_rc_p);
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

/* Stock selinux_setprocattr also accepts "exec", "fscreate", "keycreate" and
 * "sockcreate", and resolves the supplied context against the ACTIVE policy
 * (security_context_to_sid). For app uids that leaked u:r:ksu:s0,
 * u:object_r:ksu_file:s0 and u:object_r:lsposed_file:s0 through
 * /proc/self/attr/sockcreate (write() succeeded instead of -EINVAL, while
 * /sys/fs/selinux/context already returned -EINVAL via my_write_context).
 *
 * my_setprocattr() cannot be reused for these names because it immediately
 * jumps to original setprocattr for name != "current". Instead validate the
 * context against backup_sepolicy here and return `size` on success (matching
 * stock's return value without touching active creds), or -EINVAL on failure.
 */
static int __nocfi kp_setprocattr_other(const char *name, void *value, size_t size)
{
    void *pol = READ_ONCE(backup_sepolicy);
    char *str = (char *)value;
    size_t len = size;
    u32 sid = 0;
    int rc;

    (void)name;
    if (!pol || !str || !len)
        return pol ? (int)size : -EINVAL;
    if (str[0] == '\0' || str[0] == '\n')
        return (int)size;
    if (str[len - 1] == '\n')
        len--;
    rc = security_context_to_sid_with_policy(pol, str, (u32)len, &sid, 0,
                                             GFP_KERNEL, NULL, NULL);
    if (rc)
        return rc;
    return (int)size;
}

static int kp_sel_setproc_pre(struct kprobe *p, struct pt_regs *regs)
{
    const char *name;

    (void)p;
    if (current_uid().val < 10000)
        return 0;
    name = (const char *)regs->regs[0];
    if (!name)
        return 0;
    if (name[0] == 'c' && !strcmp(name, "current")) {
        instruction_pointer_set(regs, (unsigned long)my_setprocattr);
        return 1;
    }
    if ((name[0] == 's' && !strcmp(name, "sockcreate")) ||
        (name[0] == 'f' && !strcmp(name, "fscreate")) ||
        (name[0] == 'k' && !strcmp(name, "keycreate")) ||
        (name[0] == 'e' && !strcmp(name, "exec"))) {
        instruction_pointer_set(regs, (unsigned long)kp_setprocattr_other);
        return 1;
    }
    return 0;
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
    bool is_syscall;
    (void)p;
    if (enable_root_hide &&
        kp_path_arg_is_hidden(regs, &is_syscall) && is_syscall) {
        instruction_pointer_set(regs, (unsigned long)kp_fake_enoent);
        return 1;
    }
    /* mirror the cheap work the sucompat pre-handlers do on the
     * newfstatat/faccessat side so the two syscall timings stay balanced */
    kp_timing_sink += current_uid().val + 1;
    return 0;
}

static int kp_faccessat2_pre(struct kprobe *p, struct pt_regs *regs)
{
    bool is_syscall;
    (void)p;
    if (enable_root_hide &&
        kp_path_arg_is_hidden(regs, &is_syscall) && is_syscall) {
        instruction_pointer_set(regs, (unsigned long)kp_fake_enoent);
        return 1;
    }
    kp_timing_sink += current_uid().val + 1;
    return 0;
}

static int kp_faccessat_pre(struct kprobe *p, struct pt_regs *regs)
{
    bool is_syscall;
    (void)p;
    if (enable_root_hide &&
        kp_path_arg_is_hidden(regs, &is_syscall) && is_syscall) {
        instruction_pointer_set(regs, (unsigned long)kp_fake_enoent);
        return 1;
    }
    return 0;
}

static int kp_newfstatat_pre(struct kprobe *p, struct pt_regs *regs)
{
    bool is_syscall;
    (void)p;
    if (enable_root_hide &&
        kp_path_arg_is_hidden(regs, &is_syscall) && is_syscall) {
        instruction_pointer_set(regs, (unsigned long)kp_fake_enoent);
        return 1;
    }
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
static struct kprobe kp_faccessat = {
    .symbol_name = "__arm64_sys_faccessat",
    .pre_handler = kp_faccessat_pre,
};
static struct kprobe kp_newfstatat = {
    .symbol_name = "__arm64_sys_newfstatat",
    .pre_handler = kp_newfstatat_pre,
};

static bool open_ok, access_hooked, context_ok, setproc_ok, policy_ok, statx_ok, faccessat2_ok;
static bool faccessat_ok, newfstatat_ok;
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

    if (enable_root_hide) {
        if (!reg_one(&kp_faccessat, "faccessat")) {
            faccessat_ok = true;
            ok++;
        }
        if (!reg_one(&kp_newfstatat, "newfstatat")) {
            newfstatat_ok = true;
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
    if (faccessat_ok)
        unregister_kprobe(&kp_faccessat);
    if (newfstatat_ok)
        unregister_kprobe(&kp_newfstatat);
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
    if (faccessat_ok)
        unregister_kprobe(&kp_faccessat);
    if (newfstatat_ok)
        unregister_kprobe(&kp_newfstatat);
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
