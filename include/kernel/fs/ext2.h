#ifndef BANIX_KERNEL_FS_EXT2_H
#define BANIX_KERNEL_FS_EXT2_H

#include <stddef.h>
#include <stdint.h>

struct inode;
struct block_device;      /* 阶段 7: 经块设备挂载用的不透明句柄 (见 kernel/dev/blockdev.h) */

/*
 * ============================ ext2 ============================
 *
 * 【挂载来源】
 *   - ext2_mount_mem(): 从**内存中的镜像**解析 (Limine 模块 / 宿主机测试),
 *     挂到 /mnt, **只读** (create/unlink/mkdir/rmdir/write 一律 BANIX_EROFS)。
 *   - ext2_mount_blkdev(): 经 struct block_device 读 ATA 上的 ext2 (阶段 7);
 *     设备带 write 回调时**可写** (阶段 8), create/write/unlink/mkdir/rmdir
 *     落盘且跨重启保留。
 *
 * 【不变式】
 *   1. 绝不 panic —— 任何畸形都返回负错误码;
 *   2. 绝不越界访问 —— 每个字节偏移在解引用前都过边界检查;
 *   3. 内存镜像绝不写 —— img_write() 对 dev == NULL 直接 BANIX_EROFS,
 *      写路径另有 fs->rw 检查 (双保险)。
 *   设计与已知限制见 docs/writable-root.md。
 *
 * 【错误码】直接返回/比较 include/banix/error.h 里的宏本身 (它们是负值);
 *   不要写 -BANIX_ENOENT (那是 +2)。错误码含义:
 *     BANIX_EINVAL  镜像/超块/组描述符/目录项自相矛盾 (畸形)
 *     BANIX_ENOSYS  合法但刻意不支持 (extent 文件、三级间接、未知 incompat 特性)
 *     BANIX_ENOENT  目录里没有这个名字 / readdir 序号越界
 *     BANIX_ENOTDIR lookup 的目标不是目录 / 把目录当文件读
 *     BANIX_EROFS   在只读挂载 (内存镜像) 上尝试写入
 *     BANIX_ENOMEM  堆分配失败
 *
 * 【生命周期】挂载成功后镜像与私有上下文**常驻** (没有 umount), 镜像不拷贝;
 *   失败路径会把已分配的东西全部释放。
 * ============================================================================
 */

/*
 * 从内存镜像挂载 ext2 (只读)。
 *
 *   image       : 镜像基址。可以是 Limine 模块的地址 (HHDM 虚拟地址), 也可以是
 *                 宿主机测试里的 malloc 缓冲 —— 本模块只做内存读, 不关心来源。
 *   size        : 镜像字节数。所有解析都必须落在这个范围内。
 *   out_root    : 成功时拿到**已加引用**的根目录 inode (调用方交给 vfs_mount,
 *                 由 mount 持有; 挂载失败时调用方负责 vfs_inode_put)。
 *   out_fsname  : 成功时指向静态字符串 "ext2" (不要释放、不要改写)。
 *
 * 返回 BANIX_OK / 负错误码。本函数不打印、不 panic、不取锁。
 *
 * 校验链 (顺序即实现顺序, 任一条不满足立即返回):
 *   1. 参数非空、size >= 2048 (1024 引导块 + 1024 超块);
 *   2. 超块 magic == 0xEF53; s_rev_level 属于 {0,1}; s_log_block_size 属于 {0,1,2};
 *   3. s_inode_size: rev1 下 >= 128 且是 2 的幂且 <= 块大小; rev0 下视作 128;
 *   4. s_blocks_count / s_inodes_count 非零且 <= 本模块上限; 且
 *      s_blocks_count * 块大小 <= size (镜像截断在这里就会被拒);
 *   5. s_free_blocks_count / s_r_blocks_count / s_free_inodes_count 与总数自洽;
 *   6. s_first_data_block 必须等于 (块大小 == 1024 ? 1 : 0);
 *   7. s_blocks_per_group / s_inodes_per_group 属于 [1, 8*块大小] (位图一页装得下);
 *   8. 块组数 = ceil((blocks_count - first_data_block) / blocks_per_group) <= 本模块上限;
 *      组描述符表整表落在镜像内;
 *   9. 每个组描述符的 块位图/inode 位图/inode 表 块号 < blocks_count 且不越镜像;
 *      inode 表块数足够放 inodes_per_group 个 inode;
 *  10. inode 表总容量 >= inodes_count; 根 inode (2) 可读且是目录。
 *
 * 运行时 (读数据/列目录时) 还会二次校验: 每个数据块号 (含间接块里的)
 * < blocks_count 且不越镜像; 目录项 rec_len 4 字节对齐且不越出本块; 名字不含 '/' 或 '\0'。
 */
int ext2_mount_mem(const void *image, size_t size, struct inode **out_root,
                   const char **out_fsname);

/*
 * ------------------------------------------------------------------ 阶段 7: 经块设备挂载
 *
 * 与 ext2_mount_mem() 的区别**只有一个**: 字节从哪来。
 *   - ext2_mount_mem()    : 常驻内存的镜像 (Limine 模块 / initramfs / 宿主测试);
 *   - ext2_mount_blkdev() : `struct block_device` (ATA PIO 等) —— 挂载**不把镜像整体
 *                           拷进内存**, 元数据 (超块/组描述符/inode/间接块) 与文件数据
 *                           都按需经设备读。校验链与上层 ops **一行未改**。
 *
 *   dev       : 已初始化的块设备 (见 kernel/dev/blockdev.h), 必须带 read 回调;
 *   part_lba  : 文件系统在设备上的起始**扇区** (整盘 ext2 传 0);
 *   out_root / out_fsname: 与 ext2_mount_mem() 同义。
 *
 * 返回 BANIX_OK / 负错误码。是否"像 ext2"的判定与内存路径**完全同一条校验链**:
 * 畸形/截断 -> BANIX_EINVAL, 合法但本阶段不支持 -> BANIX_ENOSYS; 而**设备读失败
 * 原样上抛**(如 BANIX_ETIMEDOUT) —— 盘超时不是"镜像畸形", 压成 EINVAL 会让上层
 * 分不清"盘坏了"和"根本不是 ext2"。
 *
 * 【不做 umount】与内存路径同一生命周期: 挂载成功后常驻到关机 (阶段 5 没有 umount),
 * 所以设备模式下的单块 bounce 缓冲也随挂载常驻 (见 ext2.c 的说明)。
 * -------------------------------------------------------------------------------
 */

int ext2_mount_blkdev(struct block_device *dev, uint64_t part_lba,
                      struct inode **out_root, const char **out_fsname);

#endif /* BANIX_KERNEL_FS_EXT2_H */
