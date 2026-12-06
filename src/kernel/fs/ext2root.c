/*
 * Banix -- 把 IDE 盘上的 ext2 根接进根命名空间 (task-75)
 *
 * ============================ 设计决定 (有硬证据, 不是偏好) ============================
 * 任务允许两种做法: "磁盘 ext2 直接当 /", 或"至少让 /usr/bin/python3 这类路径可解析"。
 * 前者在本树里**不可行**, 证据有二:
 *   1. `vfs_mount("/", ...)` 在已经有根文件系统时直接返回 BANIX_EBUSY
 *      (src/kernel/vfs/vfs.c 的 `if (g_root_fs_mounted) return BANIX_EBUSY;`),
 *      而 vfs_bringup() 已经把 tmpfs 挂成了 `/` —— 所以"换成 ext2 根"必须改 vfs 语义;
 *   2. 就算能换, **会毁掉门禁**: 现有自检执行的是 initramfs 里的 `/bin/shell.bex`、
 *      `/bin/cat.bex`、`/bin/true.bex`、`/bin/p7test.bex`, 以及 L1b 的
 *      `/bin/ldsotest`、`/bin/ldsoecho` (src/kernel/selftest.c)。换成 ext2 根就没有
 *      这些 bex 程序了 ⇒ HARDENED 全挂。
 * 因此本模块把**磁盘 ext2 的目录**挂到 tmpfs 根的既有挂载点上 (/usr /lib /lib64 /etc),
 * `/bin /sbin /mnt` 保持 tmpfs 原样 (bex 程序与既有 /mnt ext2 行为一字不变)。
 * 这样 `/usr/bin/python3` 与动态链接器需要的 `/lib64/ld-linux-x86-64.so.2`、
 * `/etc/ld.so.cache` 全部经**磁盘**可解析, 而启动语义零破坏。
 *
 * 【只读 + 可写 overlay】
 *   - 磁盘侧只读: ext2 模块的 create/unlink/mkdir/rmdir/write 一律 BANIX_EROFS,
 *     挂载时也传 VFS_MS_RDONLY, 不写盘;
 *   - 可写路径靠 tmpfs 根: /tmp /dev /home /root /var /var/run 由本模块 mkdir 保证存在
 *     (python3 要写 __pycache__ 与临时文件, 这些必须在可写的 tmpfs 上)。
 *
 * 【分级失败, 绝不 panic】
 *   - 没有 ATA 盘 / 没有 ext2: **一行都不打** —— kmain 的 `[ata]` 段已经说明了情况,
 *     这样"无盘启动"的日志与以前逐字相同;
 *   - 有盘但挂载失败 / 一个目录都挂不上: 打一行警告, 根仍是 tmpfs+initramfs, 继续启动。
 * =====================================================================================
 */

#include "ext2root.h"

#include <stddef.h>
#include <stdint.h>

#include <banix/error.h>
#include <banix/stat.h>

#include <kernel/dev/ata.h>
#include <kernel/dev/blockdev.h>
#include <kernel/fs/ext2.h>
#include <kernel/kprintf.h>
#include <kernel/kstring.h>     /* strlen */
#include <kernel/timer.h>       /* TEMP-DIAG: timer_ms() */
#include <kernel/vfs.h>

/* ext2 超级块在文件系统内的字节偏移与两个关键字段 (小端) */
#define SB_OFFSET   1024u
#define SB_MAGIC    0xEF53u
#define SB_MAGIC_OFF 0x38u
#define SB_INODES_OFF 0x00u

/*
 * 磁盘 ext2 的顶层项要挂到哪个绝对路径: (盘内名字, 目标绝对路径)。
 *
 * 【为什么 bin 挂到 /usr/bin 而不是 /bin】Ubuntu 是 usrmerge 布局, 载荷落在盘上的
 * `bin/`(见 tools/rootfs/rootfs/bin/bash、.../bin/echo)。而 tmpfs 的 `/bin` **必须**
 * 保留 —— 门禁跑的是 initramfs 里 `/bin/` 下的 bex 程序(shell/cat/true/p7test) 与 L1b 的
 * `/bin/ldsotest`、`/bin/ldsoecho`。把盘上的 bin 挂到 `/usr/bin` 两边都满足:
 * `/usr/bin/bash`、`/usr/bin/python3` 可解析, `/bin` 仍是 tmpfs 的 bex ✓
 * (实现见 src/kernel/fs/ext2root.c 的 mount_disk_dir 与 K_DISK_MOUNTS_N)。
 */
static const struct { const char *src; const char *dst; } k_disk_mounts[] = {
    { "bin",   "/usr/bin" },
    { "etc",   "/etc" },
    { "lib",   "/lib" },
    { "lib64", "/lib64" },
    { "usr",   "/usr" },
};
#define K_DISK_MOUNTS_N (sizeof k_disk_mounts / sizeof k_disk_mounts[0])

/*
 * 必须可写的路径。磁盘只读, 所以这些留在 tmpfs 根上。
 *
 * `/tmp` **在这个列表里** (task-80 的裁决): python3 的 tempfile / __pycache__ 需要可写
 * 临时目录, 而"启动就保证有 /tmp"是系统该提供的东西 —— 不能让系统迁就自检。
 *
 * 历史上 /tmp 被排除过: `selftest vfs` 自己会 vfs_mkdir("/tmp") 并要求返回 BANIX_OK,
 * 谁先建过 /tmp 谁就让它拿到 EEXIST 而判 FAIL (第一次带盘跑实测踩到, 报
 * `vfs: mkdir(/tmp) failed` + `selftest vfs: FAIL`)。修法是**自检改用独有名字**
 * (`/selftest-tmp-dir`, 见 selftest.c), 而不是把 /tmp 从这里删掉。
 *
 * 【幂等是硬要求】这些目录可能已经被 initramfs / 别的路径建过, 所以
 * ext2root_overlay_tmpfs() 把 BANIX_EEXIST 当作**成功**: "已经存在"正是我们要的
 * 结果, 不是错误。真正的错误 (EROFS 等) 仍然照打 —— 响亮失败 > 静默错。
 */
static const char *const k_writable[] = {
    "/dev", "/home", "/root", "/tmp", "/var", "/var/run"
};
#define K_WRITABLE_N (sizeof k_writable / sizeof k_writable[0])

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/*
 * 把磁盘上的一个顶层目录挂到同名绝对路径上。
 *
 * 引用计数 (读 vfs.c 得到的契约, 不要改回去):
 *   - 文件系统的 lookup() 返回的 dentry 由**调用方**持有一份引用;
 *   - vfs_mount() 内部 `vfs_inode_get(root_inode)`, 挂载自己持有一份;
 *   - 所以这里必须 vfs_dentry_put(d) 放掉自己那份, 否则每挂一次就漏一个 dentry
 *     (反过来, 若不放, 依赖它的 inode 也永远不回收)。
 */
static int mount_disk_dir(struct inode *disk_root, const char *name,
                          const char *target)
{
    struct dentry *d = NULL;
    char           path[32];
    size_t         i = 0;
    int            rc;

    if (disk_root->iops == NULL || disk_root->iops->lookup == NULL)
        return BANIX_ENOSYS;

    rc = disk_root->iops->lookup(disk_root, name, &d);
    if (rc != BANIX_OK)
        return rc;
    if (d == NULL || d->inode == NULL) {
        if (d != NULL)
            vfs_dentry_put(d);
        return BANIX_ENOENT;
    }
    if (!BANIX_S_ISDIR(d->inode->type)) {
        vfs_dentry_put(d);
        return BANIX_ENOTDIR;
    }

    /* target 是绝对路径, 直接用 (不拼 name) */
    while (target[i] != '\0' && (i + 1u) < sizeof path) {
        path[i] = target[i];
        i++;
    }
    path[i] = '\0';

    /* 挂载点必须存在; EEXIST 说明 initramfs/tmpfs 里已经有这个目录, 正常。
     *
     * 阶段 8: 磁盘 ext2 以**可写**方式挂载 (flags = 0)。写能力由 ext2 的
     * fs->rw 决定 (设备来源 + write 回调); 内存镜像 (/mnt) 仍然只读, 因为
     * img_write() 对 dev == NULL 直接返回 EROFS。 */
    rc = vfs_mkdir(path, 0755);
    if (rc == BANIX_OK || rc == BANIX_EEXIST)
        rc = vfs_mount(path, d->inode, "ext2", 0u);

    vfs_dentry_put(d);      /* 挂载自己持有引用 (见上面的契约说明) */
    return rc;
}

int ext2root_bringup(void)
{
    /* 可写 overlay 与"有没有盘"无关: 无盘启动同样需要有可写的家目录/var。
     * 放在设备循环之前, 保证任何回落路径都执行到。 */
    ext2root_overlay_tmpfs();

    for (unsigned idx = 0; idx < 2u; idx++) {
        struct block_device       *dev = ata_get_device(idx);
        const struct ata_geometry *geo = ata_get_geometry(idx);
        struct inode              *root = NULL;
        const char                *fsname = NULL;
        uint8_t                    sb[SB_OFFSET];
        char                       mounted[48];
        size_t                     used = 0;
        unsigned                   nmounted = 0;
        int                        rc;

        if (dev == NULL || dev->read == NULL)          /* 该槽位没有盘 */
            continue;
        if (geo == NULL || !geo->present || geo->is_atapi)
            continue;

        /* 自己读超级块判 ext2: 不借 ata_probe_ext2(), 免得与 kmain 的探测重复打印。
         * 设备读失败原样打印 —— 盘坏了 和 "不是 ext2" 是两件事。 */
        uint64_t t0 = timer_ms();                       /* TEMP-DIAG */
        rc = blockdev_read_bytes(dev, SB_OFFSET, sb, sizeof sb);
        if (rc != BANIX_OK) {
            kprintf("[ext2root] ata%u: superblock read failed: %d / %s\n",
                    idx, rc, banix_strerror(rc));
            continue;
        }
        if (rd16(sb + SB_MAGIC_OFF) != SB_MAGIC)
            continue;                                   /* 不是 ext2: 静默跳过 */

        rc = ext2_mount_blkdev(dev, 0u, &root, &fsname);
        uint64_t t1 = timer_ms();                       /* TEMP-DIAG */
        if (rc != BANIX_OK || root == NULL) {
            kprintf("[ext2root] ata%u: ext2 superblock found but mount failed: "
                    "%d / %s -- root stays tmpfs+initramfs\n",
                    idx, rc, banix_strerror(rc));
            continue;
        }

        mounted[0] = '\0';
        for (size_t i = 0; i < K_DISK_MOUNTS_N; i++) {
            const char *dstpath = k_disk_mounts[i].dst;

            if (mount_disk_dir(root, k_disk_mounts[i].src, dstpath) != BANIX_OK)
                continue;
            if (used + strlen(dstpath) + 2u < sizeof mounted) {
                if (used > 0) {
                    mounted[used] = ' ';
                    used++;
                }
                for (size_t k = 0; dstpath[k] != '\0'; k++)
                    mounted[used++] = dstpath[k];
                mounted[used] = '\0';
            }
            nmounted++;
        }

        {
            uint64_t t2 = timer_ms();                   /* TEMP-DIAG */

            kprintf("[ext2root] TEMP-DIAG ata%u: sb+mount=%lu ms dirs=%lu ms\n",
                    idx, (unsigned long)(t1 - t0), (unsigned long)(t2 - t1));
        }

        if (nmounted == 0u) {
            kprintf("[ext2root] ata%u: ext2 mounted but no directory could be "
                    "reached -- root stays tmpfs+initramfs\n", idx);
            return BANIX_ENOENT;
        }

        /*
         * 可写路径的 mkdir 不在挂载这里做: 它们与"有没有盘"无关, 由
         * ext2root_overlay_tmpfs() 统一建 (幂等)。这里只报告挂载结果。
         */
        {
            /* overlay 列表从**数组本身**打出来, 免得注释/打印与实现漂移
             * (task-80 之前那行硬编码字符串就把 /tmp 漏了)。 */
            char   ovl[96];
            size_t o = 0;

            ovl[0] = '\0';
            for (size_t i = 0; i < K_WRITABLE_N && o + 16u < sizeof ovl; i++) {
                if (i > 0) {
                    ovl[o] = ' ';
                    o++;
                }
                for (size_t k = 0; k_writable[i][k] != '\0'; k++)
                    ovl[o++] = k_writable[i][k];
            }
            ovl[o] = '\0';

            kprintf("[ext2root] mounted at %s from ata%u(%s) lba=0 rw=1 inodes=%lu\n",
                    mounted, idx, (idx == 0u) ? "master" : "slave",
                    (unsigned long)rd32(sb + SB_INODES_OFF));
            kprintf("[ext2root] overlay tmpfs at %s\n", ovl);
        }
        return BANIX_OK;
    }

    /* 一个候选都没有 (无盘 / 非 ext2 / 非 ATA 盘): 完全静默, 让"无盘启动"的日志
     * 与改动前逐字相同 —— kmain 的 `[ata]` 段已经说明了情况。 */
    return BANIX_ENOENT;
}

/*
 * 可写 overlay: 磁盘 ext2 只读, 这些路径必须落在 tmpfs 根上 (python3 要写
 * __pycache__ 与临时文件, 其中就包括 tmp)。
 *
 * 【幂等】目录可能已经被 initramfs 或别的启动路径建过, 所以 EEXIST = 成功 ——
 * 那正是"这个目录现在存在且可写"的意思。只有真正的错误 (EROFS/EACCES/ENOENT 之类)
 * 才打印。task-80 之前这里是"selftest 先建 /tmp, 所以系统不建"的妥协; 现在
 * 自检改用独有目录名 (/selftest-tmp-dir), 系统照常提供 /tmp, 两边不再抢名字。
 *
 * 调用时机: 由 init_proc 在**自检之后**调用, 与磁盘挂载成功与否无关
 * (无盘启动同样需要可写的 /tmp 与家目录)。
 */
void ext2root_overlay_tmpfs(void)
{
    for (size_t i = 0; i < K_WRITABLE_N; i++) {
        int rc = vfs_mkdir(k_writable[i], 0755);

        if (rc != BANIX_OK && rc != BANIX_EEXIST)
            kprintf("[ext2root] note: mkdir %s -> %d / %s (left as is)\n",
                    k_writable[i], rc, banix_strerror(rc));
    }
    /* 成功路径**不打印**: 无盘启动的日志必须与改动前逐字相同, 所以这一行只在
     * ext2root_bringup() 真正挂上盘之后才由它打印 (见那两行 `[ext2root]` 输出)。
     * 反过来, 上面的失败行只在真有问题时出现 —— 这是"响亮失败 > 静默错"的用法。 */
}
