#ifndef BANIX_KERNEL_VFS_BRINGUP_H
#define BANIX_KERNEL_VFS_BRINGUP_H

/*
 * ============================ 文件系统引导 (阶段 5) ============================
 *
 * 把"根文件系统是怎么来的"这件事集中在一个地方, 而不是散在 kmain 里:
 *
 *   1. vfs_init()                 —— VFS 核心状态 (挂载表/inode 表/锁)
 *   2. ramfs_create_root()        —— 造 tmpfs 的根目录 inode
 *      vfs_mount("/", ...)        —— 把它登记成 `/`
 *   3. ramfs_unpack(initramfs)    —— 把 Limine 模块里的 BANIXFS1 镜像灌进 `/`
 *   4. ext2_mount_mem(ext2.img)   —— 从内存镜像解析 ext2
 *      vfs_mount("/mnt", ...)     —— **只读** 挂到 `/mnt`
 *   5. 给当前 (boot) 线程装上 fd 表 0/1/2 与 cwd=`/`
 *
 * 为什么 ext2 挂只读: 阶段 5 先要"能读别的文件系统"这件事成立; 写 ext2 需要
 * 块设备层与日志/一致性处理, 那是阶段 6+ 与真实磁盘一起做的事。见 ext2.c 头部。
 *
 * 分级失败, **绝不 panic**: 没有 initramfs 就当空根目录; 没有 ext2 镜像就不挂 /mnt;
 * 每一项都打印清楚发生了什么。内核必须始终能继续跑下去。
 * ============================================================================
 */

void vfs_bringup(void);

#endif /* BANIX_KERNEL_VFS_BRINGUP_H */
