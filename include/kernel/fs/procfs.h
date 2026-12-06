/*
 * Banix -- procfs (phase 7, S2-16)
 *
 * A read-only, generate-on-open filesystem mounted at /proc.  The kernel had no
 * procfs before this file (grep procfs -> 0 hits), and glibc / coreutils /
 * python all read a few entries during startup, so the set below is the measured
 * minimum rather than "everything Linux has":
 *
 *     /proc/uptime          seconds since boot, one number + '\n'
 *     /proc/version         "Linux version ..." one line
 *     /proc/meminfo         MemTotal / MemFree / MemAvailable (kB)
 *     /proc/self/status     Name / Pid / Ppid / State
 *     /proc/self/stat       Linux field order, first 24 fields
 *     /proc/self/maps       the VMA table (see the honest note in the .c file)
 *
 * Layout rules that callers can rely on: every line is "key: value\n" (or a
 * single value + '\n' for the single-number files), the content always ends with
 * a newline, and the byte count is reported by procfs_generate().
 *
 * Wiring: procfs_mount() does the whole job (root inode + vfs_mount("/proc")),
 * but the pieces are exposed separately so the caller can mount it wherever it
 * wants.  Nothing here panics: an unknown path is just -ENOENT.
 */

#ifndef BANIX_KERNEL_FS_PROCFS_H
#define BANIX_KERNEL_FS_PROCFS_H

#include <stdint.h>

struct inode;

#define PROCFS_MOUNT_PATH "/proc"

/* Allocate the root inode (a VFS_DIR) with the procfs operation tables. */
int procfs_create_root(struct inode **out);

/* Convenience: create the root and vfs_mount() it at PROCFS_MOUNT_PATH. */
int procfs_mount(void);

/*
 * Generate the content of `path` into `buf` (capacity `cap`) and return the
 * number of bytes written (0 = unknown path, buffer left untouched).
 * `path` may be given with or without the "/proc" prefix, e.g. either
 * "/proc/uptime" or "uptime".  Used by the read path and directly testable.
 */
uint64_t procfs_generate(const char *path, char *buf, uint64_t cap);

#endif /* BANIX_KERNEL_FS_PROCFS_H */
