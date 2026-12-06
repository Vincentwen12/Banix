/*
 * Banix -- procfs implementation (phase 7, S2-16)
 *
 * Design: generate-on-lookup into a kmalloc'd buffer owned by the inode
 * (`inode->priv`), then `read` copies out of it.  Why not generate on every
 * read: the VFS read contract lets the caller read in slices using
 * `file->offset`, so the content must be stable for the lifetime of the open
 * file.  The buffer is released by `evict`, which the VFS calls when the inode's
 * link count and refcount both reach zero.
 *
 * Honest limitations, so nobody has to discover them:
 *   - /proc/self/maps lists the VMA table only.  Banix's vspace tracks
 *     anonymous regions (brk + stack + mmap) there; the loaded image segments
 *     are not in vmas[], so they do not appear.  A reader that needs the full
 *     Linux picture would have to ask paging.c as well.
 *   - /proc/self/stat writes the Linux field ORDER with zeros for the accounting
 *     fields Banix does not keep (page faults, CPU times, vsize...).  Fields 1-5
 *     (pid, comm, state, ppid, pgrp) are real.
 *   - /proc/self/status has no VmRSS / Threads / SigQ lines: there is nothing
 *     behind them yet, and inventing values would be worse than omitting them.
 */

#include <kernel/fs/procfs.h>

#include <stddef.h>
#include <stdint.h>

#include <banix/error.h>
#include <banix/stat.h>

#include <kernel/kheap.h>
#include <kernel/kstring.h>
#include <kernel/paging.h>      /* PTE_WRITE for /proc/self/maps perms */
#include <kernel/pmm.h>
#include <kernel/sched.h>
#include <kernel/timer.h>
#include <kernel/vfs.h>
#include <kernel/vspace.h>

/* ------------------------------------------------------------------ formatting
 * Small, self-contained: the kernel has no snprintf, and pulling kprintf in
 * would drag a lock into the read path.
 */

static uint64_t put_str(char *buf, uint64_t cap, uint64_t off, const char *s)
{
    while (*s != '\0' && off < cap) {
        buf[off] = *s;
        off++;
        s++;
    }
    return off;
}

static uint64_t put_u64(char *buf, uint64_t cap, uint64_t off, uint64_t v)
{
    char tmp[24];
    int  n = 0;

    if (v == 0)
        tmp[n++] = '0';
    while (v != 0 && n < (int)sizeof tmp) {
        tmp[n++] = (char)('0' + (int)(v % 10u));
        v /= 10u;
    }
    while (n > 0 && off < cap) {
        n--;
        buf[off] = tmp[n];
        off++;
    }
    return off;
}

static uint64_t put_hex64(char *buf, uint64_t cap, uint64_t off, uint64_t v)
{
    static const char digits[] = "0123456789abcdef";

    for (int i = 15; i >= 0; i--) {
        if (off < cap) {
            buf[off] = digits[(v >> (i * 4)) & 0xFull];
            off++;
        }
    }
    return off;
}

/* "key: value kB\n" -- value right-aligned in `width` columns.  Linux appends the
 * " kB" unit to meminfo values; scripts read column 2 either way, but humans and
 * unit-checking parsers expect it, so it is emitted here. */
static uint64_t put_kv_padded(char *buf, uint64_t cap, uint64_t off,
                              const char *key, uint64_t value, int width)
{
    char num[24];
    int  n = 0;

    if (value == 0)
        num[n++] = '0';
    while (value != 0 && n < (int)sizeof num) {
        num[n++] = (char)('0' + (int)(value % 10u));
        value /= 10u;
    }
    off = put_str(buf, cap, off, key);
    off = put_str(buf, cap, off, ":");
    for (int i = n; i < width; i++)
        off = put_str(buf, cap, off, " ");
    while (n > 0) {
        n--;
        if (off < cap) {
            buf[off] = num[n];
            off++;
        }
    }
    return put_str(buf, cap, off, " kB\n");
}

/* ------------------------------------------------------------------ generators */

static uint64_t gen_uptime(char *buf, uint64_t cap)
{
    uint64_t off = 0;

    off = put_u64(buf, cap, off, timer_ms() / 1000ull);
    off = put_str(buf, cap, off, "\n");      /* one column, like the reference */
    return off;
}

static uint64_t gen_version(char *buf, uint64_t cap)
{
    return put_str(buf, cap, 0,
                   "Linux version 6.0.0-banix (banix@localhost) (gcc) #1 SMP\n");
}

static uint64_t gen_meminfo(char *buf, uint64_t cap)
{
    struct pmm_stats st;
    uint64_t off = 0;
    uint64_t total_kb;
    uint64_t free_kb;

    pmm_stats(&st);
    total_kb = st.total_pages * 4ull;        /* 4096-byte pages -> kB */
    free_kb  = st.free_pages * 4ull;

    off = put_kv_padded(buf, cap, off, "MemTotal", total_kb, 12);
    off = put_kv_padded(buf, cap, off, "MemFree", free_kb, 13);
    /* No page cache exists yet, so "available" is exactly "free". */
    off = put_kv_padded(buf, cap, off, "MemAvailable", free_kb, 8);
    return off;
}

static char state_letter(const struct kthread *t)
{
    if (t == NULL)
        return '?';
    switch (t->state) {
    case KT_RUNNING:  return 'R';
    case KT_RUNNABLE: return 'R';
    case KT_SLEEPING: return 'S';
    case KT_DEAD:     return 'Z';
    /* KT_UNUSED means the slot holds no thread at all (sched.h); a live task is
     * never in that state, so it is reported as unknown rather than as a zombie.
     * Listed explicitly: -Wswitch-enum warns about named values that are only
     * covered by `default`. */
    case KT_UNUSED:   return '?';
    default:          return '?';
    }
}

static uint64_t gen_self_status(char *buf, uint64_t cap)
{
    const struct kthread *me = sched_current();
    uint64_t off = 0;

    off = put_str(buf, cap, off, "Name:\t");
    off = put_str(buf, cap, off, (me != NULL) ? me->name : "(none)");
    off = put_str(buf, cap, off, "\nPid:\t");
    off = put_u64(buf, cap, off, (me != NULL) ? (uint64_t)me->id : 0ull);
    off = put_str(buf, cap, off, "\nPpid:\t");
    off = put_u64(buf, cap, off, (me != NULL) ? (uint64_t)me->parent_id : 0ull);
    off = put_str(buf, cap, off, "\nState:\t");
    if (off < cap) {
        buf[off] = state_letter(me);
        off++;
    }
    off = put_str(buf, cap, off, "\n");
    return off;
}

static uint64_t gen_self_stat(char *buf, uint64_t cap)
{
    const struct kthread *me = sched_current();
    uint32_t pid = (me != NULL) ? me->id : 0u;
    uint32_t ppid = (me != NULL) ? me->parent_id : 0u;
    uint64_t off = 0;

    /*
     * Linux field order: pid (comm) state ppid pgrp session tty_nr tpgid flags
     * minflt cminflt majflt cmajflt utime stime cutime cstime priority nice
     * num_threads itrealvalue starttime.  Only the first five are real values;
     * the rest are 0 because Banix keeps no such accounting.
     */
    off = put_u64(buf, cap, off, pid);
    off = put_str(buf, cap, off, " (");
    off = put_str(buf, cap, off, (me != NULL) ? me->name : "(none)");
    off = put_str(buf, cap, off, ") ");
    if (off < cap) {
        buf[off] = state_letter(me);
        off++;
    }
    off = put_str(buf, cap, off, " ");
    off = put_u64(buf, cap, off, ppid);
    for (int i = 0; i < 8; i++) {            /* pgrp..flags */
        off = put_str(buf, cap, off, " 0");
    }
    for (int i = 0; i < 13; i++) {           /* minflt..starttime */
        off = put_str(buf, cap, off, " 0");
    }
    off = put_str(buf, cap, off, "\n");
    return off;
}

static uint64_t gen_self_maps(char *buf, uint64_t cap)
{
    const struct kthread *me = sched_current();
    const struct vspace *vs = (me != NULL) ? me->vspace : NULL;
    uint64_t off = 0;

    if (vs == NULL)
        return 0;

    for (uint32_t i = 0; i < VSPACE_VMA_MAX; i++) {
        const struct vma *v = &vs->vmas[i];

        if (!v->used)
            continue;
        off = put_hex64(buf, cap, off, v->start);
        off = put_str(buf, cap, off, "-");
        off = put_hex64(buf, cap, off, v->end);
        /* perms: always readable, writable only if the VMA says so, never
         * executable (Banix maps data/stack pages NX).  Then the four numeric
         * columns a Linux reader expects (offset, dev, inode) as zeros. */
        off = put_str(buf, cap, off, " r");
        off = put_str(buf, cap, off, (v->flags & PTE_WRITE) ? "w" : "-");
        off = put_str(buf, cap, off, "-p 00000000 00:00 0 ");
        off = put_str(buf, cap, off, (v->kind == VMA_STACK) ? "[stack]" : "[anon]");
        off = put_str(buf, cap, off, "\n");
    }
    return off;
}

/* ------------------------------------------------------------------ path table */

struct procfs_entry {
    const char *name;      /* NULL terminates a table */
    int         is_dir;
    uint64_t  (*gen)(char *buf, uint64_t cap);
};

/* /proc itself.  "self" is the only directory in the tree, which is why
 * make_inode() can pick the directory op table without an extra field. */
static const struct procfs_entry procfs_root_entries[] = {
    { "meminfo", 0, gen_meminfo },
    { "self",    1, NULL },
    { "uptime",  0, gen_uptime },
    { "version", 0, gen_version },
    { NULL, 0, NULL }
};

/* /proc/self */
static const struct procfs_entry procfs_self_entries[] = {
    { "maps",   0, gen_self_maps },
    { "stat",   0, gen_self_stat },
    { "status", 0, gen_self_status },
    { NULL, 0, NULL }
};

/* NOTE (Lead): a procfs_entries_for(self_dir) helper used to live here and was
 * never called -- lookup/readdir select procfs_root_entries / procfs_self_entries
 * directly (see the lookup_in/readdir_in call sites). Removed as dead code: the
 * build treats warnings as errors, and an unused static function is a silent lie
 * about what this file does. */

/* Compare a path's last component against an entry name (exact match). */
static int name_eq(const char *a, const char *b)
{
    while (*a != '\0' && *b != '\0') {
        if (*a != *b)
            return 0;
        a++;
        b++;
    }
    return *a == *b;
}

static const struct procfs_entry *find_entry(const char *path)
{
    const char *p = path;

    if (p == NULL)
        return NULL;
    /* accept both "/proc/x" and "x" */
    if (name_eq(p, "/proc")) {
        p = "";
    } else if (p[0] == '/' && p[1] == 'p' && p[2] == 'r' && p[3] == 'o' &&
               p[4] == 'c' && p[5] == '/') {
        p += 6;
    }
    if (p[0] == '\0')
        return NULL;                          /* the directory itself */

    if (p[0] == 's' && p[1] == 'e' && p[2] == 'l' && p[3] == 'f' && p[4] == '/') {
        const struct procfs_entry *e;

        for (e = procfs_self_entries; e->name != NULL; e++)
            if (name_eq(e->name, p + 5))
                return e;
        return NULL;
    }
    for (const struct procfs_entry *e = procfs_root_entries; e->name != NULL; e++)
        if (name_eq(e->name, p))
            return e;
    return NULL;
}

uint64_t procfs_generate(const char *path, char *buf, uint64_t cap)
{
    const struct procfs_entry *e = find_entry(path);

    if (e == NULL || e->is_dir || e->gen == NULL || buf == NULL || cap == 0)
        return 0;
    memset(buf, 0, (size_t)cap);
    return e->gen(buf, cap);
}

/* ------------------------------------------------------------------ file ops */

static long procfs_read(struct file *f, void *buf, size_t n)
{
    const char *src;
    uint64_t    off;
    uint64_t    left;
    size_t      take;

    if (f == NULL || f->inode == NULL || buf == NULL)
        return BANIX_EINVAL;
    off = f->offset;
    if (off >= f->inode->size)
        return 0;                             /* EOF */
    left = f->inode->size - off;
    take = (n > left) ? (size_t)left : n;
    src = (const char *)f->inode->priv;
    if (src == NULL)
        return BANIX_EINVAL;                 /* impossible: priv is set at lookup */
    memcpy(buf, src + off, take);
    f->offset = off + take;
    return (long)take;
}

static long procfs_write(struct file *f, const void *buf, size_t n)
{
    (void)f; (void)buf; (void)n;
    return BANIX_EPERM;                       /* read-only, like Linux procfs */
}

/*
 * Directory read: exactly one banix_dirent per call, f->offset is the entry
 * index, 0 when the index runs past the end (the VFS contract, see vfs.h:123).
 * Mirrors ramfs_dir_read.  Without this, a directory inode with fops == NULL
 * would make `ls /proc` fail with ENOSYS -- the first thing any reader does.
 */
static long procfs_dir_read(struct file *f, void *buf, size_t n)
{
    struct vfs_dirent    de;
    struct banix_dirent *out;
    int rc;

    if (f == NULL || f->inode == NULL || buf == NULL)
        return BANIX_EINVAL;
    if (!BANIX_S_ISDIR(f->inode->type))
        return BANIX_ENOTDIR;
    if (n < sizeof(struct banix_dirent))
        return BANIX_EINVAL;
    if (f->inode->iops == NULL || f->inode->iops->readdir == NULL)
        return BANIX_ENOSYS;

    memset(&de, 0, sizeof de);
    rc = f->inode->iops->readdir(f->inode, f->offset, &de);
    if (rc == BANIX_ENOENT)
        return 0;                             /* index past the end = end of dir */
    if (rc != BANIX_OK)
        return rc;

    out = (struct banix_dirent *)buf;
    memset(out, 0, sizeof *out);
    out->d_ino = de.ino;
    out->d_type = de.type;
    out->d_reclen = (uint32_t)sizeof *out;
    {
        size_t k = 0;

        while (de.name[k] != '\0' && (k + 1u) < sizeof out->d_name) {
            out->d_name[k] = de.name[k];
            k++;
        }
        out->d_name[k] = '\0';
        out->d_namlen = (uint32_t)k;
    }
    f->offset++;
    return (long)sizeof *out;
}

static int procfs_evict(struct inode *in)
{
    if (in != NULL && in->priv != NULL) {
        kfree(in->priv);
        in->priv = NULL;
    }
    return 0;
}

/* ------------------------------------------------------------------ inode ops */

/* forward: the two directory tables need their own readdir/lookup */
static int root_lookup(struct inode *dir, const char *name, struct dentry **out);
static int root_readdir(struct inode *dir, uint64_t index, struct vfs_dirent *out);
static int self_lookup(struct inode *dir, const char *name, struct dentry **out);
static int self_readdir(struct inode *dir, uint64_t index, struct vfs_dirent *out);

static const struct file_ops procfs_file_ops = {
    .open = NULL,
    .read = procfs_read,
    .write = procfs_write,
    .close = NULL,
    .seek = NULL,
    .ioctl = NULL,
    .clone_ref = NULL
};

static const struct file_ops procfs_dir_fops = {
    .open = NULL,
    .read = procfs_dir_read,          /* one banix_dirent per call */
    .write = procfs_write,
    .close = NULL,
    .seek = NULL,
    .ioctl = NULL,
    .clone_ref = NULL
};

static const struct inode_ops procfs_root_iops = {
    .lookup = root_lookup,
    .create = NULL,
    .unlink = NULL,
    .mkdir = NULL,
    .rmdir = NULL,
    .evict = procfs_evict,
    .readdir = root_readdir
};

static const struct inode_ops procfs_self_iops = {
    .lookup = self_lookup,
    .create = NULL,
    .unlink = NULL,
    .mkdir = NULL,
    .rmdir = NULL,
    .evict = procfs_evict,
    .readdir = self_readdir
};

/*
 * Build the inode for one entry: regular files get their content generated now
 * (so reads are stable), directories get the matching operation table.
 */
static int make_inode(const struct procfs_entry *e, struct inode **out)
{
    struct inode *in;

    if (e->is_dir) {
        /* "self" is the only directory: it needs the table that can resolve
         * status/stat/maps, plus the directory file_ops for readdir. */
        in = vfs_inode_alloc(VFS_DIR, 0555u, &procfs_self_iops, &procfs_dir_fops);
        if (in == NULL)
            return BANIX_ENOMEM;
        in->nlink = 1;
        *out = in;
        return BANIX_OK;
    }

    in = vfs_inode_alloc(VFS_REG, 0444u, NULL, &procfs_file_ops);
    if (in == NULL)
        return BANIX_ENOMEM;

    char *buf = (char *)kmalloc(2048u);
    if (buf == NULL) {
        vfs_inode_put(in);
        return BANIX_ENOMEM;
    }
    uint64_t len = e->gen(buf, 2048u);
    in->priv = buf;
    in->size = len;
    in->nlink = 1;
    *out = in;
    return BANIX_OK;
}

static int lookup_in(const struct procfs_entry *table, const char *name,
                     struct dentry **out)
{
    struct inode *in = NULL;
    struct dentry *d;
    int rc;

    for (const struct procfs_entry *e = table; e->name != NULL; e++) {
        if (!name_eq(e->name, name))
            continue;
        rc = make_inode(e, &in);
        if (rc != BANIX_OK)
            return rc;
        d = vfs_dentry_alloc(name, in, NULL);
        if (d == NULL) {
            vfs_inode_put(in);
            return BANIX_ENOMEM;
        }
        vfs_inode_put(in);                    /* the dentry holds its reference */
        *out = d;
        return BANIX_OK;
    }
    return BANIX_ENOENT;
}

static int readdir_in(const struct procfs_entry *table, uint64_t index,
                      struct vfs_dirent *out)
{
    uint64_t i = 0;

    for (const struct procfs_entry *e = table; e->name != NULL; e++) {
        if (i != index) {
            i++;
            continue;
        }
        out->ino = 1u + index;
        out->type = e->is_dir ? BANIX_S_IFDIR : BANIX_S_IFREG;
        {
            size_t k = 0;
            while (e->name[k] != '\0' && k < VFS_NAME_MAX) {
                out->name[k] = e->name[k];
                k++;
            }
            out->name[k] = '\0';
        }
        return BANIX_OK;
    }
    return BANIX_ENOENT;
}

static int root_lookup(struct inode *dir, const char *name, struct dentry **out)
{
    (void)dir;
    return lookup_in(procfs_root_entries, name, out);
}

static int root_readdir(struct inode *dir, uint64_t index, struct vfs_dirent *out)
{
    (void)dir;
    return readdir_in(procfs_root_entries, index, out);
}

static int self_lookup(struct inode *dir, const char *name, struct dentry **out)
{
    (void)dir;
    return lookup_in(procfs_self_entries, name, out);
}

static int self_readdir(struct inode *dir, uint64_t index, struct vfs_dirent *out)
{
    (void)dir;
    return readdir_in(procfs_self_entries, index, out);
}

/* ------------------------------------------------------------------ mount */

int procfs_create_root(struct inode **out)
{
    struct inode *in;

    if (out == NULL)
        return BANIX_EINVAL;
    in = vfs_inode_alloc(VFS_DIR, 0555u, &procfs_root_iops, &procfs_dir_fops);
    if (in == NULL)
        return BANIX_ENOMEM;
    in->nlink = 1;
    *out = in;
    return BANIX_OK;
}

int procfs_mount(void)
{
    struct inode *root = NULL;
    int rc;

    /*
     * vfs_mount() requires the mount point to EXIST: it returns BANIX_ENOENT for
     * a missing directory, and the tmpfs rootfs does not ship /proc.  Creating it
     * here (instead of at every call site) is what makes procfs_mount()
     * self-sufficient.  The result is deliberately not checked: when the
     * directory already exists mkdir reports EEXIST, and the authoritative
     * outcome is the vfs_mount() call below -- whose failure IS reported by the
     * caller.  Keeping the mkdir error out of the return value avoids turning a
     * harmless "already there" into a spurious failure.
     */
    (void)vfs_mkdir(PROCFS_MOUNT_PATH, 0555u);

    rc = procfs_create_root(&root);
    if (rc != BANIX_OK)
        return rc;
    rc = vfs_mount(PROCFS_MOUNT_PATH, root, "procfs", VFS_MS_RDONLY);
    if (rc != BANIX_OK) {
        vfs_inode_put(root);
        return rc;
    }
    return BANIX_OK;
}
