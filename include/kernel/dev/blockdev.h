#ifndef BANIX_KERNEL_DEV_BLOCKDEV_H
#define BANIX_KERNEL_DEV_BLOCKDEV_H

#include <stddef.h>
#include <stdint.h>

/*
 * ============================ 块设备抽象 (阶段 7, D1) ============================
 *
 * 【为什么现在才出现这个类型】阶段 5 的 ext2 **不接块设备层**: 它从常驻内存的镜像
 * (Limine 模块) 解析, 所谓"读磁盘"全是有界 memcpy。`include/kernel/fs/ext2.h` 与
 * `src/kernel/fs/ext2.c` 里为此留了**注释形式的接缝**:
 *     int ext2_mount_blkdev(struct block_device *dev, uint64_t part_lba,
 *                           struct inode **out_root, const char **out_fsname);
 * 但那个注释是**唯一的**接缝 —— 全树当时既没有这个类型, 也没有那个函数的声明或实现
 * (grep 只命中注释)。本文件就是把这个类型补上, 让 ATA 驱动有据可依, 且**签名与注释
 * 里预留的一字不差** (ext2 侧将来照抄注释即可, 不用改本类型)。
 *
 * 【契约】一次调用读 **sectors** 个 512 字节扇区到 buf:
 *   - 全有或全无: 返回 0 表示 count 个扇区**全部**写进了 buf; 返回负错误码时
 *     buf 的内容**未定义** (实现可以把已读的一部分留在里面, 调用方不得依赖);
 *   - 越界 (lba + sectors 超出 sector_count) 一律 BANIX_EINVAL, 绝不"读到别的扇区";
 *   - **不带缓存**: 本层就是搬运扇区; 页缓存/预读是上层的事;
 *   - **不睡眠/不加锁**: 调用方负责串行化 (ATA 的 PIO 是轮询驱动, 见 ata.h 的上下文约束)。
 *
 * sector_size 固定 512: ATA PIO 的物理扇区就是 512, 而 ext2 的"块"是 1024/2048/4096,
 * 由上层自己按扇区换算 —— 本层刻意不做"块"的概念, 否则两套块大小的口径迟早打架。
 */
struct block_device {
    const char *name;           /* 诊断用 ("ata0" / "ata1"); 静态字符串, 不释放 */
    uint32_t    sector_size;    /* 恒为 BLOCKDEV_SECTOR_SIZE */
    uint64_t    sector_count;   /* 设备容量 (扇区); 0 = 未知/不可用 */

    /*
     * 读 sectors 个扇区 (从 lba 起) 到 buf。返回 0 或负错误码。
     * 必须是**非 NULL** 的: 没有读能力的对象不是块设备。
     */
    int (*read)(struct block_device *dev, uint64_t lba, uint32_t sectors, void *buf);

    /*
     * 写 sectors 个扇区。**可选** (NULL = 只读设备)。ext2 在本工程里是只读的
     * (任何写操作一律 BANIX_EROFS), 所以这个槽位是给将来的可写文件系统/工具用的;
     * ATA 驱动会填上它, RAM 盘之类的只读对象可以留 NULL。
     */
    int (*write)(struct block_device *dev, uint64_t lba, uint32_t sectors, const void *buf);
};

#define BLOCKDEV_SECTOR_SIZE 512u

/* 校验 + 转发到 dev->read; dev 为 NULL / read 为 NULL / 参数越界 -> BANIX_EINVAL */
int blockdev_read(struct block_device *dev, uint64_t lba, uint32_t sectors, void *buf);

/* 同上, 写; 设备只读 (write == NULL) -> BANIX_EROFS */
int blockdev_write(struct block_device *dev, uint64_t lba, uint32_t sectors, const void *buf);

/*
 * 按**字节**区间读: 供"一次读一个 ext2 块 (1024/2048/4096 字节, 且可能不按扇区对齐)"
 * 的调用方使用。内部拆成
 *   [先读一个用于头部的整扇区] + [整扇区直读] + [尾扇区],
 * 所以对任意 offset/len 都能用, 且不需要调用方自己摆 bounce buffer。
 *   - len == 0 立即成功;
 *   - 越出设备末尾 -> BANIX_EINVAL (不截断);
 *   - 返回负值时 buf 内容未定义。
 */
int blockdev_read_bytes(struct block_device *dev, uint64_t byte_off, void *buf, size_t len);

/*
 * 按**字节**区间写: blockdev_read_bytes() 的写镜像 (阶段 8, 可写 ext2 根)。
 *   - 不足一个扇区的头/尾走"读-改-写", 因此可以安全地只改一个 inode 的 128 字节
 *     或一个目录项, 而不破坏同扇区的其它字节;
 *   - 整扇区部分直接写;
 *   - len == 0 立即成功; 越出设备末尾 -> BANIX_EINVAL (不截断);
 *   - 设备没有写回调 (dev->write == NULL) -> BANIX_EROFS。
 * 返回负值时设备上可能已经写了前面的一部分 (与 read 的"全有或全无"不同, 写不可能
 * 回滚); 调用方必须把失败当作"文件系统可能已不一致"处理, 而不是重试即可。
 */
int blockdev_write_bytes(struct block_device *dev, uint64_t byte_off,
                         const void *buf, size_t len);

#endif /* BANIX_KERNEL_DEV_BLOCKDEV_H */
