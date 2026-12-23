#!/usr/bin/env python3
"""Patch ksupatch.ko's cleanup_module relocation for the Samsung EZK4 kernel.

The CI compiles ksupatch against the ACK GKI headers, whose `struct module`
layout is 0x400 bytes with `exit` at 0x3c8. The device kernel (Samsung
6.1.162 F956BXXS4EZK4) has a larger `struct module` (0x440 bytes, BTF):
`exit` lives at 0x3d8 while 0x3c8 is `target_list`. modpost therefore emits
the cleanup_module ABS64 relocation at the wrong offset, and the module loader
writes the function pointer into `target_list`, crashing mod_sysfs_setup.
Move that relocation to 0x3d8. Idempotent.
"""
import struct
import sys

path = sys.argv[1]
d = bytearray(open(path, 'rb').read())

e_shoff = struct.unpack_from('<Q', d, 0x28)[0]
e_shentsize = struct.unpack_from('<H', d, 0x3a)[0]
e_shnum = struct.unpack_from('<H', d, 0x3c)[0]
e_shstrndx = struct.unpack_from('<H', d, 0x3e)[0]
assert e_shentsize == 64

def shdr(i):
    return struct.unpack_from('<IIQQQQIIQQ', d, e_shoff + i * 64)

secs = [shdr(i) for i in range(e_shnum)]
shstr_off = secs[e_shstrndx][4]

def cstr(base, off):
    end = d.find(b'\0', base + off)
    return bytes(d[base + off:end]).decode('utf-8', 'replace')

patched = 0
for s in secs:
    nm = cstr(shstr_off, s[0])
    if nm != '.rela.gnu.linkonce.this_module':
        continue
    symtab = secs[s[6]]
    strtab = secs[symtab[6]]
    count = s[5] // 24
    for j in range(count):
        roff, rinfo, radd = struct.unpack_from('<QQq', d, s[4] + j * 24)
        symidx = rinfo >> 32
        st_name = struct.unpack_from('<I', d, symtab[4] + symidx * 24)[0]
        sname = cstr(strtab[4], st_name)
        if sname == 'cleanup_module' and roff == 0x3c8:
            struct.pack_into('<Q', d, s[4] + j * 24, 0x3d8)
            patched += 1
        elif sname == 'cleanup_module' and roff == 0x3d8:
            print('already patched')
            patched += 1

if patched == 0:
    print('error: cleanup_module relocation not found in', path, file=sys.stderr)
    sys.exit(1)

open(path, 'wb').write(d)
print('ok: cleanup_module relocation -> 0x3d8')
