#!/usr/bin/env python3
"""Generate flask.h / av_permissions.h from the target kernel's classmap.h.

The in-tree genheaders.c can't be built on the CI host (kernel types clash
with <sys/types.h>).  This script parses security/selinux/include/classmap.h
(including COMMON_* macro expansion) and writes the same class ids and
permission bit masks that genheaders would emit, so the constants used by
KernelSU's selinux_hide code match the running kernel exactly.
"""

import os
import re
import sys


def load_defines(text):
    # Join backslash-continued lines.
    text = text.replace("\\\n", " ")
    defines = {}
    for line in text.splitlines():
        m = re.match(r"\s*#define\s+([A-Za-z_][A-Za-z0-9_]*)\s+(.*)", line)
        if not m:
            continue
        name, rhs = m.group(1), m.group(2).strip()
        if '"' in rhs or re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", rhs):
            defines[name] = rhs
    return defines


def expand_tokens(body, defines, seen=None):
    """Expand a comma-separated list of "literals" and macro names."""
    if seen is None:
        seen = set()
    perms = []
    for raw in body.split(","):
        tok = raw.strip()
        if not tok:
            continue
        if tok.startswith('"') and tok.endswith('"'):
            perms.append(tok[1:-1])
        elif tok in defines and tok not in seen:
            perms.extend(expand_tokens(defines[tok], defines, seen | {tok}))
        else:
            # Unknown token (e.g. NULL or a macro from an unparsed header).
            continue
    return perms


def parse_classes(text):
    start = text.find("secclass_map")
    if start < 0:
        raise SystemExit("secclass_map not found in classmap.h")
    body = text[text.find("{", start):]
    classes = []
    for m in re.finditer(r'\{\s*"([^"]+)"\s*,\s*\{([^{}]*)\}\s*\}', body):
        name, perms_body = m.group(1), m.group(2)
        classes.append((name, perms_body))
    return classes


def main():
    kern = os.environ.get("KDIR")
    if not kern:
        sys.exit("KDIR env var required")

    sec = os.path.join(kern, "security", "selinux")
    inc = os.path.join(sec, "include")
    os.makedirs(inc, exist_ok=True)

    with open(os.path.join(inc, "classmap.h"), encoding="utf-8", errors="replace") as f:
        classmap = f.read()

    defines = load_defines(classmap)
    raw_classes = parse_classes(classmap)

    # Initial SIDs
    init_sids = []
    with open(os.path.join(inc, "initial_sid_to_string.h"), encoding="utf-8", errors="replace") as f:
        sid_re = re.compile(r'\s*"([^"]+)",\s*$')
        for line in f:
            m = sid_re.match(line)
            if m:
                init_sids.append(m.group(1))

    classes = []
    for name, perms_body in raw_classes:
        perms = expand_tokens(perms_body, defines)
        classes.append((name, perms))

    flask = os.path.join(inc, "flask.h")
    with open(flask, "w", encoding="utf-8", newline="\n") as f:
        f.write("/* SPDX-License-Identifier: GPL-2.0 */\n")
        f.write("/* Generated from classmap.h for the KernelSU build. */\n")
        f.write("#ifndef _SEPOL_FLASK_H_\n#define _SEPOL_FLASK_H_\n\n")
        f.write("/* Initial SIDs */\n")
        f.write("enum {\n")
        for i, s in enumerate(init_sids):
            sname = re.sub(r"[^A-Za-z0-9]", "_", s).upper()
            f.write(f"    SECINITSID_{sname} = {i + 1},\n")
        f.write(f"    SECINITSID_NUM = {len(init_sids) + 1}\n")
        f.write("};\n\n")
        f.write("static const char *const initial_sid_to_string[] = {\n")
        f.write("    NULL,\n")
        for s in init_sids:
            f.write(f'    "{s}",\n')
        f.write("    NULL,\n};\n\n")
        f.write("/* Security classes */\n")
        for i, (name, _) in enumerate(classes):
            cname = re.sub(r"[^A-Za-z0-9]", "_", name).upper()
            f.write(f"#define SECCLASS_{cname}  {i + 1}\n")
        f.write("\n/* Security class permissions */\n")
        for name, perms in classes:
            cname = re.sub(r"[^A-Za-z0-9]", "_", name).upper()
            if len(perms) > 64:
                raise SystemExit(f"class {name} has {len(perms)} permissions (>64)")
            for bit, perm in enumerate(perms):
                pname = re.sub(r"[^A-Za-z0-9]", "_", perm).upper()
                f.write(f"#define {cname}__{pname}  0x{1 << bit:08x}UL\n")
        f.write("\n#endif /* _SEPOL_FLASK_H_ */\n")

    print(f"wrote {flask} ({os.path.getsize(flask)} bytes, {len(classes)} classes)")

    # Kept for compatibility with headers that include av_permissions.h.
    av_perms = os.path.join(inc, "av_permissions.h")
    with open(av_perms, "w", encoding="utf-8", newline="\n") as f:
        f.write("/* SPDX-License-Identifier: GPL-2.0 */\n")
        f.write("/* Auto-generated stub; real values live in the kernel. */\n")
        f.write("#ifndef _SELINUX_AV_PERMISSIONS_H_\n")
        f.write("#define _SELINUX_AV_PERMISSIONS_H_\n\n")
        f.write("#define AV_PERM_XPERN 0x0FFFFFFFUL\n")
        f.write("\n#endif\n")
    print(f"wrote {av_perms} ({os.path.getsize(av_perms)} bytes)")


if __name__ == "__main__":
    main()
