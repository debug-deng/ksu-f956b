#!/usr/bin/env python3
"""Instrument KSU v3.3.1 (+0001/0002) for pa3q late-load hard-freeze bisection.

Writes fsync'd step markers to /data/local/tmp/w/ksu_steps.log so the exact last
completed init sub-step survives a hard lockup + watchdog reboot.
Also honors KSU_INIT_PARAMS env var in ksud late-load to pass module params
(e.g. KSU_INIT_PARAMS="ksu_step_limit=32" to stop after step 32).

Usage: python3 instrument_pa3q_debug.py <ksu_tree_root>
"""
import pathlib
import re
import sys


def replace_once(text, old, new, label):
    if old not in text:
        raise SystemExit(f"ANCHOR NOT FOUND [{label}]:\n{old[:300]}")
    if text.count(old) < 1:
        raise SystemExit(f"ANCHOR COUNT 0 [{label}]")
    return text.replace(old, new, 1)


def main():
    root = pathlib.Path(sys.argv[1])
    kdir = root / "kernel"

    # 1. core/init.c : helper + instrumented late-load branch + early init steps
    init_p = kdir / "core/init.c"
    s = init_p.read_text()

    helper = r'''
#include <linux/fs.h>

int ksu_step_limit = 1000;
module_param_named(ksu_step_limit, ksu_step_limit, int, 0644);
static int ksu_step_seq;

void ksu_debug_step(int id, const char *name)
{
    struct file *f;
    char buf[160];
    int len;
    loff_t pos = 0;

    pr_emerg("KSU_STEP %d %s\n", id, name);
    f = filp_open("/data/local/tmp/w/ksu_steps.log", O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (!IS_ERR(f)) {
        len = scnprintf(buf, sizeof(buf), "[%d] id=%d %s\n", ++ksu_step_seq, id, name);
        kernel_write(f, buf, len, &pos);
        vfs_fsync(f, 0);
        filp_close(f, NULL);
    }
}

#define KSU_CHECK_STEP(id) do { if ((id) >= ksu_step_limit) goto ksu_debug_tail; } while (0)

int __init kernelsu_init(void)
'''
    s = replace_once(s, "int __init kernelsu_init(void)\n", helper, "init helper insert")

    # Common pre-branch single-occurrence calls (all unique in kernelsu_init body before else branch)
    pre_steps = [
        ("    ksu_init_symbol_resolver();\n", 10, "symbol_resolver"),
        ("    ksu_cred = prepare_creds();\n", 11, "prepare_creds_main"),
        ("    ksu_syscall_hook_init();\n", 14, "syscall_hook_init"),
        ("    ksu_module_blacklist_init();\n", 15, "module_blacklist_init"),
        ("    ksu_feature_init();\n", 16, "feature_init"),
        ("    ksu_sulog_init();\n", 17, "sulog_init"),
        ("    ksu_adb_root_init();\n", 18, "adb_root_init"),
        ("    ksu_lsm_hook_init();\n", 19, "lsm_hook_init"),
        ("    ksu_selinux_hide_init();\n", 20, "selinux_hide_init"),
        ("    ksu_shell_su_adb_only_init();\n", 21, "shell_su_adb_only_init"),
        ("    ksu_supercalls_init();\n", 22, "supercalls_init"),
        ("    ksu_app_profile_init();\n", 23, "app_profile_init"),
    ]
    for line, sid, name in pre_steps:
        s = replace_once(s, line, line + f"    ksu_debug_step({sid}, \"{name}\"); KSU_CHECK_STEP({sid});\n", name)

    # Instrument kdp_init & defex_init calls after their closing brace blocks:
    s = replace_once(s, "    ret = ksu_samsung_kdp_init();\n", "    ksu_debug_step(9, \"before_kdp_init\");\n    ret = ksu_samsung_kdp_init();\n    ksu_debug_step(9, \"after_kdp_init\");\n", "kdp_init anchor")
    s = replace_once(s, "    ret = ksu_samsung_defex_init();\n", "    ksu_debug_step(12, \"before_defex_init\");\n    ret = ksu_samsung_defex_init();\n    ksu_debug_step(13, \"after_defex_init\");\n", "defex_init anchor")

    old_late_block = """    if (ksu_late_loaded) {
        pr_info("late load mode, skipping kprobe hooks\\n");

        apply_kernelsu_rules();
        cache_sid();
        setup_ksu_cred();

        // Grant current process (ksud late-load) root
        // with KSU SELinux domain before enforcing SELinux, so it
        // can continue to access /data/app etc. after enforcement.
        escape_to_root_for_init();

        ksu_allowlist_init();
        ksu_load_allow_list();

        ksu_syscall_hook_manager_init();

        ksu_throne_tracker_init();
        ksu_observer_init();
        ksu_file_wrapper_init();

        ksu_boot_completed = true;
        track_throne(false);

        ksu_feature_apply_forced();

        if (!getenforce()) {
            pr_info("Permissive SELinux, enforcing\\n");
            setenforce(true);
        }
"""
    new_late_block = """    if (ksu_late_loaded) {
        ksu_debug_step(30, "late_branch_enter");
        pr_info("late load mode, skipping kprobe hooks\\n");

        apply_kernelsu_rules();
        ksu_debug_step(31, "apply_rules_done"); KSU_CHECK_STEP(31);
        cache_sid();
        ksu_debug_step(32, "cache_sid_done"); KSU_CHECK_STEP(32);
        setup_ksu_cred();
        ksu_debug_step(33, "setup_ksu_cred_done"); KSU_CHECK_STEP(33);

        escape_to_root_for_init();
        ksu_debug_step(34, "escape_root_done"); KSU_CHECK_STEP(34);

        ksu_allowlist_init();
        ksu_debug_step(35, "allowlist_init_done"); KSU_CHECK_STEP(35);
        ksu_load_allow_list();
        ksu_debug_step(36, "load_allowlist_done"); KSU_CHECK_STEP(36);

        ksu_syscall_hook_manager_init();
        ksu_debug_step(37, "syscall_hook_mgr_done"); KSU_CHECK_STEP(37);

        ksu_throne_tracker_init();
        ksu_debug_step(38, "throne_tracker_init_done"); KSU_CHECK_STEP(38);
        ksu_observer_init();
        ksu_debug_step(39, "observer_init_done"); KSU_CHECK_STEP(39);
        ksu_file_wrapper_init();
        ksu_debug_step(40, "file_wrapper_init_done"); KSU_CHECK_STEP(40);

        ksu_boot_completed = true;
        track_throne(false);
        ksu_debug_step(41, "track_throne_done"); KSU_CHECK_STEP(41);

        ksu_feature_apply_forced();
        ksu_debug_step(42, "feature_forced_done"); KSU_CHECK_STEP(42);

        ksu_debug_step(43, "before_getenforce"); KSU_CHECK_STEP(43);
        if (!getenforce()) {
            pr_info("Permissive SELinux, enforcing\\n");
            setenforce(true);
        }
        ksu_debug_step(44, "enforcing_done"); KSU_CHECK_STEP(44);
"""
    s = replace_once(s, old_late_block, new_late_block, "late block")

    # Insert ksu_debug_tail label right before the module kobject_del tail block
    tail_anchor = """#ifdef MODULE
#ifndef CONFIG_KSU_DEBUG
    kobject_del(&THIS_MODULE->mkobj.kobj);
#endif
#endif
    return 0;
}

void __exit kernelsu_exit(void)"""
    new_tail = """ksu_debug_tail:
    ksu_debug_step(998, "at_tail_before_kobject_del");
#ifdef MODULE
#ifndef CONFIG_KSU_DEBUG
    kobject_del(&THIS_MODULE->mkobj.kobj);
#endif
#endif
    ksu_debug_step(999, "after_kobject_del_return0");
    return 0;
}

void __exit kernelsu_exit(void)"""
    s = replace_once(s, tail_anchor, new_tail, "kobject_del tail label")

    init_p.write_text(s)

    # Instrument escape_to_root_for_init wherever it is defined (app_profile.c in 3.3.1)
    found_esc = None
    for pth in kdir.rglob('*.c'):
        t = pth.read_text()
        mm = re.search(r"(void escape_to_root_for_init\([^)]*\)\s*\{)(.*?)(\n\})", t, re.S)
        if mm:
            found_esc = (pth, t, mm)
            break
    if not found_esc:
        raise SystemExit('escape_to_root_for_init definition not found')
    pth, t, mm = found_esc
    lines_out = []
    idx = 340
    for ln in mm.group(2).splitlines():
        st = ln.strip()
        if st.startswith('commit_creds('):
            lines_out.append(f'    ksu_debug_step({idx}, "escape_before_commit_creds");')
            idx += 1
            lines_out.append(ln)
            lines_out.append(f'    ksu_debug_step({idx}, "escape_after_commit_creds");')
            idx += 1
        else:
            lines_out.append(ln)
            if st.startswith('struct cred *cred = prepare_creds(') or st.startswith('cred = prepare_creds('):
                lines_out.append(f'    ksu_debug_step({idx}, "escape_after_prepare_creds");')
                idx += 1
            elif st.startswith('setup_selinux('):
                lines_out.append(f'    ksu_debug_step({idx}, "escape_after_setup_selinux");')
                idx += 1
            elif 'ksu_samsung_defex_sync_current()' in st:
                lines_out.append(f'    ksu_debug_step({idx}, "escape_after_defex_sync");')
                idx += 1
    t2 = t[:mm.start(2)] + "\n".join(lines_out) + t[mm.end(2):]
    t2 = 'extern void ksu_debug_step(int id, const char *name);\n' + t2
    pth.write_text(t2)
    print('instrumented escape_to_root_for_init in', pth)

    # 2. selinux.c : instrument cache_sid per-context lookups
    sel_p = kdir / "selinux/selinux.c"
    st = sel_p.read_text()
    st = "extern void ksu_debug_step(int id, const char *name);\n" + st
    sid_ids = [320, 322, 324, 326, 328]
    cnt = [0]

    def add_cache_mark(match):
        i = cnt[0]
        cnt[0] += 1
        line = match.group(0)
        sid = sid_ids[i] if i < len(sid_ids) else 329
        return line + f"\n    ksu_debug_step({sid}, \"secctx_to_secid_call_{i}\");\n"

    # insert before each security_secctx_to_secid in cache_sid only
    cm = re.search(r"void cache_sid\([^)]*\)\s*\{(.*?)\n\}", st, re.S)
    if not cm:
        raise SystemExit("cache_sid not found in selinux.c")
    cbody = cm.group(1)
    parts = cbody.split("    err = security_secctx_to_secid(")
    new_cb = parts[0]
    for i, p in enumerate(parts[1:]):
        sid = sid_ids[i] if i < len(sid_ids) else 329
        new_cb += f"    ksu_debug_step({sid}, \"cache_sid_before_call_{i}\");\n    err = security_secctx_to_secid(" + p
        new_cb += f"    ksu_debug_step({sid + 1}, \"cache_sid_after_call_{i}\");\n"
    st = st[:cm.start(1)] + new_cb + st[cm.end(1):]
    sel_p.write_text(st)
    print("instrumented cache_sid with", len(parts) - 1, "lookups")

    # 3. rules.c : mark apply_kernelsu_rules sub-phases
    rules_p = kdir / "selinux/rules.c"
    rt = rules_p.read_text()
    rt = "extern void ksu_debug_step(int id, const char *name);\n" + rt
    rm = re.search(r"void apply_kernelsu_rules\([^)]*\)\s*\{(.*?)\n\}", rt, re.S)
    if not rm:
        raise SystemExit("apply_kernelsu_rules not found")
    rbody = rm.group(1)
    rbody = replace_once(rbody, "    old_pol = rcu_dereference_protected(selinux_state.policy, lockdep_is_held(&selinux_state.policy_mutex));",
        "    old_pol = rcu_dereference_protected(selinux_state.policy, lockdep_is_held(&selinux_state.policy_mutex));\n    ksu_debug_step(210, \"rules_old_pol_read\");", "rules old_pol")
    rbody = replace_once(rbody, "    backup_sepolicy = ksu_dup_sepolicy(old_pol);",
        "    backup_sepolicy = ksu_dup_sepolicy(old_pol);\n    ksu_debug_step(211, \"rules_backup_dup_done\");", "rules backup dup")
    rbody = replace_once(rbody, "    pol = ksu_dup_sepolicy(old_pol);",
        "    pol = ksu_dup_sepolicy(old_pol);\n    ksu_debug_step(212, \"rules_pol_dup_done\");", "rules pol dup")
    rbody = replace_once(rbody, "    db = &pol->policydb;",
        "    db = &pol->policydb;\n    ksu_debug_step(213, \"rules_db_ready\");", "rules db ready")
    rbody = replace_once(rbody, "    rcu_assign_pointer(selinux_state.policy, pol);",
        "    ksu_debug_step(214, \"rules_before_assign\");\n    rcu_assign_pointer(selinux_state.policy, pol);\n    ksu_debug_step(215, \"rules_after_assign\");", "rules assign")
    rbody = replace_once(rbody, "    synchronize_rcu();",
        "    synchronize_rcu();\n    ksu_debug_step(216, \"rules_after_sync_rcu\");", "rules sync rcu")
    rbody = replace_once(rbody, "    reset_avc_cache();",
        "    reset_avc_cache();\n    ksu_debug_step(217, \"rules_after_reset_avc\");", "rules reset avc")
    rt = rt[:rm.start(1)] + "\n    ksu_debug_step(205, \"apply_rules_enter\");\n" + rbody + "\n    ksu_debug_step(218, \"apply_rules_exit\");\n" + rt[rm.end(1):]
    rules_p.write_text(rt)
    print("instrumented apply_kernelsu_rules")

    # 4. late_load.rs : support KSU_INIT_PARAMS env var
    ll_p = root / "userspace/ksud/src/late_load.rs"
    lt = ll_p.read_text()
    old_params = """        let params = if allow_shell {
            cstr!("allow_shell=1")
        } else {
            cstr!("")
        };
        ksuinit::load_module(&ko_data, params).context("Failed to load kernelsu.ko")?;"""
    new_params = """        let mut pstr = if allow_shell { String::from("allow_shell=1") } else { String::new() };
        if let Ok(extra) = std::env::var("KSU_INIT_PARAMS") {
            if !extra.trim().is_empty() {
                if !pstr.is_empty() { pstr.push(' '); }
                pstr.push_str(extra.trim());
            }
        }
        info!("Loading module with params: {pstr}");
        let params_c = std::ffi::CString::new(pstr).unwrap();
        ksuinit::load_module(&ko_data, &params_c).context("Failed to load kernelsu.ko")?;"""
    lt = replace_once(lt, old_params, new_params, "late_load params")
    ll_p.write_text(lt)
    print("instrumented late_load.rs KSU_INIT_PARAMS support OK")


if __name__ == "__main__":
    main()
