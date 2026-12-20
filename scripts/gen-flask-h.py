#!/usr/bin/env python3
"""Generate minimal flask.h / av_permissions.h stubs from the samsung
kernel's classmap.h and initial_sid_to_string.h.

The in-tree genheaders.c can't be built on the CI host (kernel types
clash with <sys/types.h>).  These stubs only need to satisfy the include
chain for the KSU module build — the real SECCLASS/SECURITY__/PROCESS__
values live in the kernel's own flask.h and are looked up at runtime.
"""

import os
import re
import sys

# SELinux permission bits used by KSU's selinux_hide.c and avc calls.
# Values match the standard SELinux flask.h numbering; they only matter
# at compile time for this stub.
SECURITY_PERMS = [
    ("COMMON_AUDIT_WRITE",     0x00000001),
    ("COMMON_AUDIT_CONTROL",   0x00000002),
    ("COMMON_CAP_AUDIT_WRITE", 0x00000004),
    ("CHECK_CONTEXT",          0x00000008),
    ("COMPUTE_AV",             0x00000010),
    ("COMPUTE_MEMBER",         0x00000020),
    ("COMPUTE_RELABEL",        0x00000040),
    ("COMPUTE_USER",           0x00000080),
    ("COMMON_DAC_AUDIT_WRITE",  0x00000100),
    ("COMMON_DAC_READ_SEARCH",  0x00000200),
    ("COMMON_DAC_OVERRIDE",    0x00000400),
    ("LOAD_POLICY",            0x00000800),
    ("COMPUTE_BOOT_CONTEXT",   0x00001000),
    ("SETFSCONT",              0x00002000),
    ("SETSCREATE_AS",          0x00004000),
    ("SETSCREATE_CON",         0x00008000),
    ("COMMON_PVR_AUDIT_WRITE", 0x00010000),
]

PROCESS_PERMS = [
    ("FORK",       0x00000001),
    ("TRANSITION", 0x00000002),
    ("SIGCHLD",    0x00000004),
    ("SIGINH",     0x00000008),
    ("SIGKILL",    0x00000010),
    ("SIGPTRACE",  0x00000020),
    ("SIGNAL",     0x00000040),
    ("PTRACE",     0x00000080),
    ("GETSCHEDULE", 0x00000100),
    ("SETSCHEDULE", 0x00000200),
    ("GETPGID",    0x00000400),
    ("SETPGID",    0x00000800),
    ("GETSESSION", 0x00001000),
    ("SETSESSION", 0x00002000),
    ("GETPGROUP",  0x00004000),
    ("SETPGROUP",  0x00008000),
    ("SETCURRENT", 0x00010000),
]


def main():
    kern = os.environ.get("KDIR")
    if not kern:
        sys.exit("KDIR env var required")

    sec = os.path.join(kern, "security", "selinux")
    inc = os.path.join(sec, "include")
    os.makedirs(inc, exist_ok=True)

    # classmap.h entries look like:
    #     { "security",
    #     { "process",
    #     { "file",
    # Common permission blocks are also quoted lines ("common_file", ...)
    # inside #define COMMON_* macros — skip names starting with "common_".
    class_re = re.compile(r'\s*\{\s*"([^"]+)",\s*$')

    classes = []
    with open(os.path.join(sec, "include", "classmap.h")) as f:
        for line in f:
            m = class_re.match(line)
            if m and not m.group(1).startswith("common_"):
                classes.append(m.group(1))

    # initial_sid_to_string.h entries are plain quoted strings ("kernel",)
    # without the leading brace used in classmap.h.
    sid_re = re.compile(r'\s*"([^"]+)",\s*$')
    init_sids = []
    with open(os.path.join(sec, "include", "initial_sid_to_string.h")) as f:
        for line in f:
            m = sid_re.match(line)
            if m:
                init_sids.append(m.group(1))

    print(f"parsed {len(classes)} classes, {len(init_sids)} initial sids")

    flask = os.path.join(inc, "flask.h")
    with open(flask, "w") as f:
        f.write("/* SPDX-License-Identifier: GPL-2.0 */\n")
        f.write("/* Auto-generated stub for the KSU build; real values\n")
        f.write(" * come from the kernel's own flask.h at runtime. */\n")
        f.write("#ifndef _SEPOL_FLASK_H_\n#define _SEPOL_FLASK_H_\n\n")
        f.write("/* Initial SIDs */\nenum {\n")
        for i, s in enumerate(init_sids):
            f.write(f"    SECINITSID_{s.upper()} = {i + 1},\n")
        f.write(f"    SECINITSID_NUM = {len(init_sids) + 1},\n")
        f.write(f"    SECINITSID_MAX = {len(init_sids) + 1}\n}};\n\n")
        f.write("/* Security classes */\n")
        for i, c in enumerate(classes):
            f.write(f"#define SECCLASS_{c.upper()}  {i + 1}\n")
        f.write("\n/* Security class permissions (compile-time stub) */\n")
        for name, bit in SECURITY_PERMS:
            f.write(f"#define SECURITY__{name}  0x{bit:08x}UL\n")
        f.write("\n/* Process class permissions (compile-time stub) */\n")
        for name, bit in PROCESS_PERMS:
            f.write(f"#define PROCESS__{name}  0x{bit:08x}UL\n")
        f.write("\n#endif /* _SEPOL_FLASK_H_ */\n")

    print(f"wrote {flask} ({os.path.getsize(flask)} bytes)")

    av_perms = os.path.join(inc, "av_permissions.h")
    with open(av_perms, "w") as f:
        f.write("/* SPDX-License-Identifier: GPL-2.0 */\n")
        f.write("/* Auto-generated stub; real values live in the kernel. */\n")
        f.write("#ifndef _SELINUX_AV_PERMISSIONS_H_\n")
        f.write("#define _SELINUX_AV_PERMISSIONS_H_\n\n")
        f.write("#define AV_PERM_XPERN 0x0FFFFFFFUL\n")
        f.write("\n#endif\n")
    print(f"wrote {av_perms} ({os.path.getsize(av_perms)} bytes)")


if __name__ == "__main__":
    main()
