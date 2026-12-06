/*
 * Banix — 文件系统引导 (阶段 5)
 *
 * 见 include/kernel/vfs_bringup.h 的契约。这里补充两处实现取舍:
 *
 * 1. **模块地址**: 复用 init_proc.c 的 init_find_module()/init_module_bytes()。
 *    匹配一律走 path 后缀, 不依赖 limine.conf 里 module_path 的顺序 —— 顺序会随
 *    编辑而变, 后缀不会。
 *
 * 2. **给 boot 线程装 fd 表**: vfs.h 把 fd 表挂在 struct kthread 上(不是全局单例),
 *    所以这里直接给 sched_current() 赋值。这是内核内部接线, 不必为它新增一个
 *    "设置当前线程 fd 表"的公开 API —— 那只会让接口面变大而没有别的用处。
 *    cwd 同理: 先 lookup 出 "/" 的 dentry, 再挂上。**cwd 持有那份引用, 所以不 put**
 *    (put 掉会让根 dentry 在 cwd 还指着它的时候被释放)。
 */

#include <kernel/vfs_bringup.h>

#include <banix/error.h>

#include <kernel/fs/ext2.h>
#include <kernel/fs/ramfs.h>
#include <kernel/init_proc.h>
#include <kernel/kprintf.h>
#include <kernel/sched.h>
#include <kernel/vfs.h>

#include <limine.h>
#include <stddef.h>
#include <stdint.h>

static void bringup_fail(const char *what, int rc)
{
    kprintf("[vfs] %s failed (%d / %s) - continuing without it\n",
            what, rc, banix_strerror(rc));
}

void vfs_bringup(void)
{
    struct inode    *root = NULL;
    struct fdtable  *fds  = NULL;
    struct dentry   *rd   = NULL;
    struct limine_file *m;
    int              rc;

    vfs_init();

    /* ---- 1) rootfs = tmpfs ---- */
    rc = ramfs_create_root(&root);
    if (rc != BANIX_OK || root == NULL) {
        bringup_fail("ramfs_create_root()", rc);
        return;                     /* 连根都没有, 后面都别做 */
    }

    rc = vfs_mount("/", root, "tmpfs", 0);
    if (rc != BANIX_OK) {
        bringup_fail("mounting \"/\"", rc);
        return;
    }
    kprintf("[vfs] / mounted as tmpfs (root inode %lu)\n",
            (unsigned long)root->ino);

    /* ---- 2) initramfs 灌进 / ---- */
    m = init_find_module("initramfs.img");
    if (m == NULL) {
        kprintf("[vfs] initramfs: no module - / stays empty\n");
    } else {
        const void *bytes = init_module_bytes(m);
        rc = ramfs_unpack(bytes, (size_t)m->size, root);
        if (rc != BANIX_OK)
            bringup_fail("ramfs_unpack(initramfs)", rc);
        else
            kprintf("[vfs] initramfs: unpacked %lu bytes into /\n",
                    (unsigned long)m->size);
    }

    /* ---- 3) ext2 镜像只读挂到 /mnt ---- */
    m = init_find_module("ext2.img");
    if (m == NULL) {
        kprintf("[vfs] ext2: no module - /mnt not mounted\n");
    } else {
        struct inode *eroot  = NULL;
        const char   *fsname = NULL;

        rc = ext2_mount_mem(init_module_bytes(m), (size_t)m->size,
                            &eroot, &fsname);
        if (rc != BANIX_OK || eroot == NULL) {
            bringup_fail("ext2_mount_mem()", rc);
        } else {
            /*
             * 挂载点必须先存在。**不要依赖 initramfs 里恰好建了 /mnt** —— 我在
             * 第一次端到端跑时就踩了这个: ext2 镜像完全正常, 却因为 rootfs 少一个
             * 目录而挂载失败, 日志只显示 "mounting /mnt failed (-2/ENOENT)",
             * 看起来像 ext2 的问题。内核自己保证挂载点存在才是稳的。
             * EEXIST 说明已经有了 (initramfs 建过), 那是正常情况。
             */
            rc = vfs_mkdir("/mnt", 0755);
            if (rc != BANIX_OK && rc != BANIX_EEXIST) {
                bringup_fail("mkdir(\"/mnt\")", rc);
            } else {
                rc = vfs_mount("/mnt", eroot, fsname ? fsname : "ext2",
                               VFS_MS_RDONLY);
                if (rc != BANIX_OK)
                    bringup_fail("mounting \"/mnt\"", rc);
                else
                    kprintf("[vfs] /mnt mounted as %s (read-only)\n",
                            fsname ? fsname : "ext2");
            }
        }
    }

    /* ---- 4) 当前 (boot) 线程的 fd 表与 cwd ---- */
    rc = vfs_fdtable_create(&fds);
    if (rc != BANIX_OK || fds == NULL) {
        bringup_fail("vfs_fdtable_create()", rc);
        return;
    }

    rc = vfs_fdtable_init_stdio(fds);
    if (rc != BANIX_OK)
        bringup_fail("vfs_fdtable_init_stdio()", rc);

    sched_current()->fds = fds;
    kprintf("[vfs] boot thread: fd 0/1/2 attached\n");

    /* 绝对路径解析不依赖 cwd, 所以这里传 NULL 是安全的 */
    rc = vfs_lookup_at(NULL, "/", &rd);
    if (rc == BANIX_OK && rd != NULL) {
        sched_current()->cwd = rd;   /* cwd 持有这份引用 (故意不 put) */
        kprintf("[vfs] cwd = /\n");
    } else {
        bringup_fail("resolving \"/\" for cwd", rc);
    }
}
