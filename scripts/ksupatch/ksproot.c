/* Test-only second instance of ksupatch under a distinct module name.
 * Loaded alongside the already-active ksupatch.ko so the new root-path
 * hiding probes can be validated without rmmod'ing the kobject_del'ed
 * ksupatch (rmmod currently oopses in kernfs_find_and_get_ns).
 * Build with: obj-m += ksproot.o (KBUILD_MODNAME=ksproot). */
#include "ksupatch.c"
