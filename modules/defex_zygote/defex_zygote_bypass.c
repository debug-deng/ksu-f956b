// SPDX-License-Identifier: GPL-2.0
/*
 * Standalone Samsung DEFEX bypass for zygote processes (Zygisk / LSPosed preload).
 *
 * Coexists with KernelSU's own task_defex_enforce kprobe without unloading anything:
 * - Always returns 0 from pre_handler so KSU's handler and the original function
 *   continue to run normally.
 * - For root zygote processes (uid=0, task == current) reading module files, sets
 *   regs->regs[0] (task argument) to NULL. On target 6.6.127, task_defex_enforce()
 *   immediately returns 0 when task == NULL (verified in disassembly: cbz x19 -> ret 0).
 *
 * Uses fixed-index character comparisons so the compiler never emits memcmp/strcmp
 * calls; only external symbols are register_kprobe and unregister_kprobe.
 */
#include <linux/cred.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/ptrace.h>
#include <linux/sched.h>

static bool comm_is_main(const char *c)
{
    return c[0] == 'm' && c[1] == 'a' && c[2] == 'i' && c[3] == 'n' && c[4] == '\0';
}

static bool comm_is_zygote_prefix(const char *c)
{
    /* "zygote", "zygote64", "zygote_next" */
    return c[0] == 'z' && c[1] == 'y' && c[2] == 'g' && c[3] == 'o' &&
           c[4] == 't' && c[5] == 'e';
}

static bool comm_is_ch_zygote(const char *c)
{
    /* "ch_zygote" (and 64-bit variant) */
    return c[0] == 'c' && c[1] == 'h' && c[2] == '_' && c[3] == 'z' &&
           c[4] == 'y' && c[5] == 'g' && c[6] == 'o' && c[7] == 't' && c[8] == 'e';
}

static int defex_zygote_pre_handler(struct kprobe *kp, struct pt_regs *regs)
{
    struct task_struct *task = (struct task_struct *)regs->regs[0];
    const char *c = current->comm;

    (void)kp;
    if (!task || task != current)
        return 0;
    if (current_uid().val != 0)
        return 0;

    if (comm_is_main(c) || comm_is_zygote_prefix(c) || comm_is_ch_zygote(c))
        regs->regs[0] = 0;

    return 0;
}

static struct kprobe defex_zygote_kp = {
    .symbol_name = "task_defex_enforce",
    .pre_handler = defex_zygote_pre_handler,
};

static int __init defex_zygote_init(void)
{
    int ret = register_kprobe(&defex_zygote_kp);

    pr_info("defex_zygote_bypass: loaded, register_kprobe ret=%d\n", ret);
    return ret;
}

static void __exit defex_zygote_exit(void)
{
    unregister_kprobe(&defex_zygote_kp);
    pr_info("defex_zygote_bypass: unloaded\n");
}

module_init(defex_zygote_init);
module_exit(defex_zygote_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("GhostSam");
MODULE_DESCRIPTION("Samsung DEFEX bypass for zygote Zygisk module preloads");
