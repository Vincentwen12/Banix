#ifndef BANIX_KERNEL_DEV_ATA_H
#define BANIX_KERNEL_DEV_ATA_H

#include <stdint.h>

#include <kernel/dev/blockdev.h>

/*
 * ============================ ATA PIO 块设备 (阶段 7, D1) ============================
 *
 * 【做法】照参考实现 `D:\BananaOS-Axion\src\kernel\dev\ata.c` 的路线, 但补上它缺的
 * 两件事 (那两件正是本次任务书点名要的):
 *   1. **每个等待都有界**: 参考实现用固定循环次数, 但没有把"超时"与"设备错误"分开,
 *      也没有把上界暴露出来。这里有两个独立的常量上界 (轮询次数 + 单命令重试次数),
 *      耗尽即返回 BANIX_ETIMEDOUT —— 绝不死等;
 *   2. **不在中断上下文里轮询**: 本驱动是**纯轮询**的, 契约写明只能在**线程上下文**
 *      调用 (见下)。它不注册中断、不使用 DMA、不假设有定时器可用 (所以早期启动就能用)。
 *
 * 【范围】只做 28-bit LBA (PIO READ/WRITE SECTORS, 0x20/0x30) 与 IDENTIFY (0xEC)。
 *   - 不做 LBA48 (0x24/0x34): 本阶段的镜像远小于 128 GiB, 而 LBA48 的寄存器窗口与
 *     错误路径是另一套; 超界的 LBA 一律 BANIX_EINVAL, 不静默截断;
 *   - 不做 DMA / 不做 ATAPI 包命令 / 不做端口映射之外的 PCI 原生模式探测: QEMU
 *     `-M pc` + `if=ide` 走的就是 legacy 端口 0x1F0/0x3F6;
 *   - **不做热插拔轮询**: 设备在 ata_init() 时探测一次。
 *
 * 【为什么轮询而不中断】PIO 的一条命令只需几十微秒量级, 中断+等待队列会把驱动与
 * 调度器/中断子系统绑在一起; 而块设备的第一批用户 (ext2 挂载) 出现在很早期, 那时
 * 调度器未必可用。轮询 + 有界超时是最少依赖的形态。
 *
 * 【上下文约束 (硬性)】所有 ata_* 必须在**线程上下文**调用:
 *   - 禁止在 ISR 里调用: 它最长会自旋 ATA_POLL_LIMIT 次端口读 (≈ 数十毫秒量级),
 *     那会把中断延迟拉到不可接受 —— 而且参考实现那种"在中断里等设备"正是要避免的;
 *   - 它**不取任何锁**、不睡眠, 所以调用方要用自己的互斥把并发访问串行化
 *     (同一时刻只能有一条 ATA 命令在飞)。
 *
 * 【与 ext2 的关系】本驱动只提供 `struct block_device` (见 blockdev.h)。
 *   把它在 ext2 侧挂上去需要 `ext2_mount_blkdev()`, 而那个函数在本阶段**尚不存在**
 *   (ext2.h / ext2.c 里只有注释形式的预留) —— 因此本文件提供 `ata_probe_ext2()`
 *   作为**同一条数据通路**的自检: 它经块设备读出超级块并校验 magic 0xEF53 + 打印几何。
 *   它不修改 ext2 的任何东西。
 */

#define ATA_SECTOR_SIZE 512u

/* --- 主通道 legacy 端口 (QEMU `-M pc` 的 if=ide) --- */
#define ATA_PRIMARY_IO    0x1F0u
#define ATA_PRIMARY_CTRL  0x3F6u

/* 端口偏移 (相对 ATA_PRIMARY_IO) */
#define ATA_REG_DATA       0x00u
#define ATA_REG_ERROR      0x01u   /* 读: 错误寄存器; 写: features */
#define ATA_REG_SECCOUNT   0x02u
#define ATA_REG_LBA_LOW    0x03u
#define ATA_REG_LBA_MID    0x04u
#define ATA_REG_LBA_HIGH   0x05u
#define ATA_REG_DRIVE      0x06u
#define ATA_REG_STATUS     0x07u   /* 读: 状态; 写: 命令 */

/* 状态位 */
#define ATA_SR_ERR   0x01u
#define ATA_SR_DRQ   0x08u
#define ATA_SR_DF    0x20u         /* device fault */
#define ATA_SR_DRDY  0x40u
#define ATA_SR_BSY   0x80u

/* 命令 */
#define ATA_CMD_READ     0x20u     /* READ SECTORS, 28-bit LBA */
#define ATA_CMD_WRITE    0x30u     /* WRITE SECTORS, 28-bit LBA */
#define ATA_CMD_IDENTIFY 0xECu

/* drive/head 寄存器: LBA 模式 + master/slave (+ LBA 高 4 位) */
#define ATA_DRIVE_MASTER 0xE0u
#define ATA_DRIVE_SLAVE  0xF0u

/*
 * 两个独立的界 (都故意暴露出来, 便于自测断言"有界"):
 *   - ATA_POLL_LIMIT: 单次"等 BSY 清 / 等 DRQ 置位"最多轮询多少次状态端口;
 *   - ATA_MAX_RETRIES: 单条命令最多重发几次 (清 ERR 后重发)。
 * 最坏总代价 = 命令数 (<= 256) * (轮询 + 数据搬运) * 重试; 全是常量, 没有递归、
 * 没有等待队列、没有依赖 tick。
 */
#define ATA_POLL_LIMIT   1000000u
#define ATA_MAX_RETRIES  3u

/* 一个通道上的两块盘 (primary master / primary slave) */
#define ATA_DEV_MAX 2u

/*
 * ---------------------------- 低层端口访问 (weak) ----------------------------
 * 照 kernel/drivers/rtc.c 的既有惯例 (rtc_cmos_read 是 weak): 4 个端口访问出口在
 * ata.c 里是 **weak** 定义, 宿主测试用**强定义**覆盖它们, 于是整个驱动逻辑
 * (IDENTIFY 解析、28-bit LBA 编址、DRQ 时序、超时、重试) 能在宿主机上对着"一块由
 * 真 ext2 镜像喂数据的假控制器"跑 —— `in`/`out` 是特权指令, 不这样做就只能
 * "编过但没跑过"。
 * 内核里它们就是 inb/outb/inw/outw 的直通, 没有额外开销 (inline 之前就一层调用)。
 */
uint8_t  ata_port_inb(uint16_t port);
void     ata_port_outb(uint16_t port, uint8_t value);
uint16_t ata_port_inw(uint16_t port);
void     ata_port_outw(uint16_t port, uint16_t value);

/* 设备几何 (IDENTIFY 的结果; 全 0 = 该槽位没有 ATA 盘) */
struct ata_geometry {
    uint8_t  present;
    uint8_t  is_atapi;              /* 出现 ATAPI 签名: 不是我们要的盘 */
    uint8_t  lba48;                 /* IDENTIFY word83 bit10; 本驱动仍只用 28-bit */
    uint64_t sectors;               /* LBA28 容量 (扇区); 超过 0x0FFFFFFF 时按 28-bit 截断 */
    char     model[41];             /* 模型串 (已去尾部空格, NUL 结尾) */
};

/*
 * 探测 primary master / slave 并填好 `struct block_device` (含几何)。
 * 返回**找到的 ATA 盘数量** (0 = 没有盘; 这种情况不是错误, 调用方自己决定是否报错)。
 * 不打印 —— 打印请调 ata_dump()。幂等: 可以重复调用 (重新探测并覆盖)。
 */
int ata_init(void);

/* 取设备: idx 0 = master, 1 = slave。不存在时返回 NULL。 */
struct block_device *ata_get_device(unsigned idx);
const struct ata_geometry *ata_get_geometry(unsigned idx);

/*
 * 自检/诊断: 经**块设备接口**读一个扇区 (lba), 校验 ext2 超级块的 magic 0xEF53,
 * 并打印几何。part_lba 是文件系统起点 (扇区); ext2 超级块在文件系统内偏移 1024 字节
 * ⇒ 扇区 part_lba + 2。
 *   返回 BANIX_OK      : magic 正确 (已打印 blocks/inodes/block_size 等)
 *   返回 BANIX_EINVAL  : 参数非法 / 读失败 / magic 不对 (都打印原因)
 * dev == NULL 时对**所有已探测到的设备**各试一次 (master 优先), 任一成功即返回 OK。
 */
int ata_probe_ext2(struct block_device *dev, uint64_t part_lba);

/* 打印每个槽位的几何 (model / 扇区数 / MiB / LBA48 标志)。 */
void ata_dump(void);

#endif /* BANIX_KERNEL_DEV_ATA_H */
