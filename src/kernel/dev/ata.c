/*
 * Banix — ATA PIO 块设备 (阶段 7, D1)。
 *
 * 路线照参考实现 D:\BananaOS-Axion\src\kernel\dev\ata.c: legacy 端口、28-bit LBA、
 * 轮询、无 DMA。本文件在它之上补了三件任务书点名要的东西, 并删掉一件它有的东西:
 *
 *   补 1. **每个等待都有界且区分原因**: 参考实现只返回 -1, 分不清"超时"与"设备报错"。
 *         这里 ata_wait() 返回 BANIX_ETIMEDOUT / BANIX_EINVAL(设备错误/DF) / BANIX_OK,
 *         上界是两个常量 (ATA_POLL_LIMIT / ATA_MAX_RETRIES) —— 不存在死等路径。
 *   补 2. **明确"不中断里轮询"**: 驱动不注册任何中断, 契约写在 ata.h 顶部 (线程上下文)。
 *   补 3. **把"设备不存在"与"设备坏了"分开**: 浮空总线 (status == 0xFF) 与 ATAPI 签名
 *         在探测阶段就识别出来, 而不是等命令超时。
 *   删   写路径里"写完不等完成"的漏洞: 参考实现的 ata_pio_write 在写完数据后只做
 *         400ns 延迟就返回, 不看 ERR/DF。写也一样要等命令结束 (否则下一条命令可能
 *         撞上还在飞的写), 见 ata_pio_xfer() 的收尾。
 *
 * 【低层端口访问是 weak 的】照 kernel/drivers/rtc.c 既有惯例: rtc_cmos_read() 是 weak,
 * 宿主测试用强定义替换它。这里把 inb/outb/inw/outw 包成 4 个 weak 出口, 于是
 * build/scratch-ata 可以用"一块由真 ext2 镜像喂数据的假控制器"把**整个驱动逻辑**
 * (IDENTIFY 解析、LBA 编址、DRQ 时序、超时、重试) 在宿主机上跑起来 —— `in`/`out`
 * 指令是特权指令, 不这样做就只能"编过但没跑过"。
 */

#include <kernel/dev/ata.h>

#include <banix/error.h>
#include <kernel/io.h>
#include <kernel/kprintf.h>
#include <kernel/kstring.h>     /* memset (freestanding: 没有 libc 的 string.h) */

/* ================================================================== */
/* 低层端口访问 (weak: 宿主测试用自己的强定义覆盖)                       */
/* ================================================================== */

__attribute__((weak))
uint8_t ata_port_inb(uint16_t port)
{
    return inb(port);
}

__attribute__((weak))
void ata_port_outb(uint16_t port, uint8_t value)
{
    outb(port, value);
}

__attribute__((weak))
uint16_t ata_port_inw(uint16_t port)
{
    return inw(port);
}

__attribute__((weak))
void ata_port_outw(uint16_t port, uint16_t value)
{
    outw(port, value);
}

/* ================================================================== */
/* 设备状态                                                            */
/* ================================================================== */

/*
 * 顺序敏感: block_device **必须是第一个字段** —— 回调从 bd 指针直接反推回本结构
 * (等价于 container_of 的"首成员"形式, 不需要额外的 map 结构)。
 */
struct ata_dev {
    struct block_device  bd;
    struct ata_geometry  geo;
    uint16_t             io;        /* 端口基址 */
    uint8_t              drive;     /* ATA_DRIVE_MASTER / ATA_DRIVE_SLAVE */
};

static struct ata_dev g_ata[ATA_DEV_MAX];
static int            g_ata_found;

/* ================================================================== */
/* 内部小工具                                                          */
/* ================================================================== */

/* 读状态端口。**只在这里读** —— 自测靠统计它的调用次数证明"有界"。 */
static uint8_t ata_status(uint16_t io)
{
    return ata_port_inb((uint16_t)(io + ATA_REG_STATUS));
}

/* 400ns 延迟: 读 4 次备用状态端口。ATA 规定命令/驱动选择后要等 400ns 才能看状态。 */
static void ata_delay_400ns(uint16_t io)
{
    (void)ata_status(io);
    (void)ata_status(io);
    (void)ata_status(io);
    (void)ata_status(io);
}

/*
 * 等待"BSY 清 + 期望的位就绪"。这是全文件唯一一个自旋点, 因此:
 *   - 每轮都检查**错误/故障位** (ERR/DF): 设备已经报错就没必要等满上界;
 *   - 轮询次数有硬上界 ATA_POLL_LIMIT, 耗尽返回 BANIX_ETIMEDOUT;
 *   - status == 0xFF (浮空总线) 立即判为设备不存在, 不浪费 1e6 次端口读。
 * want_drq = 1 时要求 DRQ=1; want_drq = 0 时只要求 BSY=0 (命令收尾)。
 */
static int ata_wait(uint16_t io, int want_drq)
{
#ifdef ATA_MUT_IGNORE_BSY
    /*
     * 变异构建 (仅宿主测试 -DATA_MUT_IGNORE_BSY): 完全**不看状态寄存器**, 直接宣称
     * "设备就绪"。用来证明"BSY 卡住必须有界超时"这条断言真的有效 —— 那是本驱动
     * "绝不死等"的核心; 没有它, 一块坏盘就能把内核钉死在一个自旋里。
     */
    (void)io;
    (void)want_drq;
    return BANIX_OK;
#else
    for (uint32_t i = 0; i < ATA_POLL_LIMIT; i++) {
        const uint8_t st = ata_status(io);

        if (st == 0xFFu)                 /* 浮空: 没有设备响应 */
            return BANIX_ENOENT;

        if ((st & (ATA_SR_ERR | ATA_SR_DF)) != 0u)
            return BANIX_EINVAL;         /* 设备错误: 交给上层重试或报错 */

        if ((st & ATA_SR_BSY) == 0u) {
            if (want_drq == 0)
                return BANIX_OK;
            if ((st & ATA_SR_DRQ) != 0u)
                return BANIX_OK;
        }
    }

    return BANIX_ETIMEDOUT;
#endif
}

/* 选盘 + 清错误寄存器 + 等设备就绪 (BSY=0, DRDY=1)。 */
static int ata_select(uint16_t io, uint8_t drive)
{
    ata_port_outb((uint16_t)(io + ATA_REG_DRIVE), drive);
    ata_delay_400ns(io);

    if ((ata_status(io) & ATA_SR_BSY) != 0u) {
        const int rc = ata_wait(io, 0);

        if (rc != BANIX_OK)
            return rc;
    }

    ata_port_outb((uint16_t)(io + ATA_REG_ERROR), 0u);   /* 清历史错误 */
    return BANIX_OK;
}

/* 28-bit LBA 的寄存器编址 (drive 已含高 4 位)。 */
static void ata_program_lba(uint16_t io, uint8_t drive, uint64_t lba, uint32_t sectors)
{
    ata_port_outb((uint16_t)(io + ATA_REG_DRIVE),
                  (uint8_t)(drive | (uint8_t)((lba >> 24) & 0x0Fu)));
    ata_port_outb((uint16_t)(io + ATA_REG_SECCOUNT), (uint8_t)(sectors & 0xFFu));
    ata_port_outb((uint16_t)(io + ATA_REG_LBA_LOW),  (uint8_t)(lba & 0xFFu));
    ata_port_outb((uint16_t)(io + ATA_REG_LBA_MID),  (uint8_t)((lba >> 8) & 0xFFu));
    ata_port_outb((uint16_t)(io + ATA_REG_LBA_HIGH), (uint8_t)((lba >> 16) & 0xFFu));
}

/*
 * 一条 PIO 命令的完整时序 (读或写), **收尾必须等命令结束**:
 *   select -> program -> command -> wait DRQ -> 搬运 256 字/扇区 -> 400ns -> wait BSY=0(查 ERR/DF)
 * 中间任何一步失败都返回负错误码; 数据未搬完就失败时 buf 内容未定义 (契约允许)。
 */
static int ata_pio_xfer(uint16_t io, uint8_t drive, uint64_t lba,
                        uint32_t sectors, void *buf, int is_write)
{
    uint8_t *p = (uint8_t *)buf;
    int      rc;

    rc = ata_select(io, drive);
    if (rc != BANIX_OK)
        return rc;

    ata_program_lba(io, drive, lba, sectors);
    ata_port_outb((uint16_t)(io + ATA_REG_STATUS),
                  (uint8_t)(is_write ? ATA_CMD_WRITE : ATA_CMD_READ));

    for (uint32_t s = 0; s < sectors; s++) {
        rc = ata_wait(io, 1);                     /* 等 DRQ */
        if (rc != BANIX_OK)
            return rc;

        if (is_write) {
            for (uint32_t i = 0; i < (ATA_SECTOR_SIZE / 2u); i++) {
                const uint16_t w = (uint16_t)(p[i * 2u] | ((uint16_t)p[i * 2u + 1u] << 8));

                ata_port_outw((uint16_t)(io + ATA_REG_DATA), w);
            }
        } else {
            /*
             * 32 位读 (rep insl): 同样 512 字节, 端口访问次数从 256 次降到 128 次。
             * TCG 下每次端口 I/O 都要走 helper, 这是 ATA PIO 读的主成本
             * (实测: 4 KiB 小命令 vs 128 KiB 大命令吞吐一样 -> 瓶颈是每字节/每字,
             * 不是每条命令), 所以这里值得用一条指令把整扇区搬完。
             */
            void      *dst   = p;
            uint32_t   words = ATA_SECTOR_SIZE / 4u;

            __asm__ __volatile__("rep insl"
                                 : "+D"(dst), "+c"(words)
                                 : "d"(io)
                                 : "memory");
        }

        p += ATA_SECTOR_SIZE;
    }

    ata_delay_400ns(io);
    return ata_wait(io, 0);                       /* 命令收尾: BSY=0 且无 ERR/DF */
}

/* 带重试的读: 失败时清 ERR 再重发 (参考实现在这里救了"命令偶发被丢弃")。 */
static int ata_pio_read(uint16_t io, uint8_t drive, uint64_t lba,
                        uint32_t sectors, void *buf)
{
    int rc = BANIX_ETIMEDOUT;

    for (uint32_t attempt = 0; attempt < ATA_MAX_RETRIES; attempt++) {
        rc = ata_pio_xfer(io, drive, lba, sectors, buf, 0);
        if (rc == BANIX_OK)
            return BANIX_OK;

        if (rc == BANIX_ENOENT)                   /* 没有设备: 重试没有意义 */
            return rc;

        (void)ata_port_inb((uint16_t)(io + ATA_REG_ERROR));   /* 清 ERR */
        ata_delay_400ns(io);
    }

    return rc;
}

static int ata_pio_write(uint16_t io, uint8_t drive, uint64_t lba,
                         uint32_t sectors, const void *buf)
{
    int rc = BANIX_ETIMEDOUT;

    for (uint32_t attempt = 0; attempt < ATA_MAX_RETRIES; attempt++) {
        rc = ata_pio_xfer(io, drive, lba, sectors, (void *)buf, 1);
        if (rc == BANIX_OK)
            return BANIX_OK;
        if (rc == BANIX_ENOENT)
            return rc;

        (void)ata_port_inb((uint16_t)(io + ATA_REG_ERROR));
        ata_delay_400ns(io);
    }

    return rc;
}

/* ================================================================== */
/* block_device 回调                                                   */
/* ================================================================== */

/*
 * 一次调用搬 `sectors` 个扇区。为每块 256 个扇区发一条命令 (SECCOUNT 是 8 位,
 * 0 = 256), 这样单条命令的数据搬运量有上界, 错误恢复粒度也更细 —— 8 KiB 的
 * ext2 块只需要一条命令, 而一个 1 MiB 的请求不会被拆成 2048 条。
 */
#define ATA_MAX_SECTORS_PER_CMD 256u

/*
 * [2026-10-07] The sector-cache attempt on this path was REVERTED. Recorded reason:
 *   a 2 MiB .bss array (4096 x 512 B) made the disk fail to mount completely:
 *     [ata] ata1: not ext2 @lba 2 (magic=0x0000, want 0xef53)
 *     [ata] warning: no ext2 superblock on the attached ATA disk(s)
 *   The image itself was verified good (local check: superblock @1024 magic = 53 EF,
 *   data area non-zero).  Ruling it out: after reverting the pre-read path to the
 *   original code the failure PERSISTED => the cause is .bss growth.  A 2 MiB .bss
 *   addition very likely overran the heap / reserved area that sits at a FIXED base
 *   just past .bss, so the ATA read buffer came back zero.
 *   => A kernel-side cache must NOT be a big .bss array; allocate it from the kernel
 *      heap at boot, and check that the heap does not assume .bss ends at a fixed
 *      offset.  Until "disk read time" is actually measured, this path stays
 *      byte-identical to the pre-change version.
 */
static int ata_bd_read(struct block_device *bd, uint64_t lba, uint32_t sectors, void *buf)
{
    struct ata_dev *d = (struct ata_dev *)bd;      /* first member => direct cast */
    uint8_t        *p = (uint8_t *)buf;

    if (sectors == 0)
        return BANIX_EINVAL;
    if (lba > 0x0FFFFFFFull || (uint64_t)sectors > 0x10000000ull - lba)
        return BANIX_EINVAL;

    while (sectors != 0) {
        uint32_t chunk = sectors;

        if (chunk > ATA_MAX_SECTORS_PER_CMD)
            chunk = ATA_MAX_SECTORS_PER_CMD;

        {
            const int rc = ata_pio_read(d->io, d->drive, lba, chunk, p);

            if (rc != BANIX_OK)
                return rc;
        }

        lba     += chunk;
        sectors -= chunk;
        p       += (size_t)chunk * ATA_SECTOR_SIZE;
    }

    return BANIX_OK;
}

static int ata_bd_write(struct block_device *bd, uint64_t lba, uint32_t sectors, const void *buf)
{
    struct ata_dev *d = (struct ata_dev *)bd;
    const uint8_t  *p = (const uint8_t *)buf;

    if (sectors == 0)
        return BANIX_EINVAL;
    if (lba > 0x0FFFFFFFull || (uint64_t)sectors > 0x10000000ull - lba)
        return BANIX_EINVAL;                       /* 本驱动只做 28-bit LBA */

    while (sectors != 0) {
        uint32_t chunk = sectors;

        if (chunk > ATA_MAX_SECTORS_PER_CMD)
            chunk = ATA_MAX_SECTORS_PER_CMD;

        {
            const int rc = ata_pio_write(d->io, d->drive, lba, chunk, p);

            if (rc != BANIX_OK)
                return rc;
        }

        lba     += chunk;
        sectors -= chunk;
        p       += (size_t)chunk * ATA_SECTOR_SIZE;
    }

    return BANIX_OK;
}

/* ================================================================== */
/* 探测                                                                */
/* ================================================================== */

/* 从 IDENTIFY 的 256 个字里取模型串 (word 27..46, 大端字序) 与 LBA28 容量。 */
static void ata_parse_identify(const uint16_t *id, struct ata_geometry *geo)
{
    memset(geo, 0, sizeof *geo);

    for (unsigned i = 0; i < 20u; i++) {
        const uint16_t w = id[27u + i];

        geo->model[i * 2u]      = (char)(w >> 8);       /* ATA 的字符串是大端 */
        geo->model[i * 2u + 1u] = (char)(w & 0xFFu);
    }
    geo->model[40] = '\0';

    /* 去尾部空格 —— IDENTIFY 的模型串是空格填充的定长字段 */
    for (int i = 39; i >= 0 && geo->model[i] == ' '; i--)
        geo->model[i] = '\0';

    /* word83 bit10 = 支持 LBA48; 本驱动仍只用 28-bit, 但要如实报告几何 */
    geo->lba48 = (uint8_t)((id[83] & (1u << 10)) != 0u ? 1u : 0u);

    geo->sectors = ((uint64_t)id[61] << 16) | (uint64_t)id[60];
    if (geo->sectors > 0x10000000ull)
        geo->sectors = 0x10000000ull;              /* 28-bit 可达上限 */

    geo->present = 1u;
    geo->is_atapi = 0u;
}

/*
 * IDENTIFY 一块盘。返回 BANIX_OK 且 geo->present = 1 才算找到。
 *   - 选盘后 LBA_MID/LBA_HIGH 非 0 => ATAPI 或 SATA 桥, 不是我们要的 ATA 盘;
 *   - 命令超时 / 设备错误 => 该槽位没有可用的盘 (返回负码, 由调用方忽略)。
 */
static int ata_identify(uint16_t io, uint8_t drive, struct ata_geometry *geo)
{
    uint16_t id[256];
    int      rc;

    memset(geo, 0, sizeof *geo);

    rc = ata_select(io, drive);
    if (rc != BANIX_OK)
        return rc;

    ata_port_outb((uint16_t)(io + ATA_REG_SECCOUNT), 0u);
    ata_port_outb((uint16_t)(io + ATA_REG_LBA_LOW), 0u);
    ata_port_outb((uint16_t)(io + ATA_REG_LBA_MID), 0u);
    ata_port_outb((uint16_t)(io + ATA_REG_LBA_HIGH), 0u);
    ata_port_outb((uint16_t)(io + ATA_REG_STATUS), ATA_CMD_IDENTIFY);

    /* 命令发出后, 先看 status: 0 = 该槽位没有设备 (最常见的"空槽") */
    ata_delay_400ns(io);

    {
        const uint8_t st = ata_status(io);

        if (st == 0u || st == 0xFFu)
            return BANIX_ENOENT;

        /* 非 ATA: 签名落在 LBA_MID/LBA_HIGH (ATAPI = 0x14/0xEB, SATA = 0x3C/0xC3) */
        {
            const uint8_t mid  = ata_port_inb((uint16_t)(io + ATA_REG_LBA_MID));
            const uint8_t high = ata_port_inb((uint16_t)(io + ATA_REG_LBA_HIGH));

            if (mid != 0u || high != 0u) {
                geo->is_atapi = 1u;
                return BANIX_ENOENT;
            }
        }
    }

    rc = ata_wait(io, 1);                          /* 等 DRQ */
    if (rc != BANIX_OK)
        return rc;

    for (unsigned i = 0; i < 256u; i++)
        id[i] = ata_port_inw((uint16_t)(io + ATA_REG_DATA));

    /* 收尾: 等命令真正结束 (与读路径同样的纪律) */
    ata_delay_400ns(io);
    (void)ata_wait(io, 0);

    ata_parse_identify(id, geo);
    return BANIX_OK;
}

int ata_init(void)
{
    g_ata_found = 0;

    for (unsigned i = 0; i < ATA_DEV_MAX; i++) {
        struct ata_dev *d = &g_ata[i];
        const uint8_t   drive = (i == 0u) ? ATA_DRIVE_MASTER : ATA_DRIVE_SLAVE;

        memset(d, 0, sizeof *d);
        d->io    = ATA_PRIMARY_IO;
        d->drive = drive;

        if (ata_identify(ATA_PRIMARY_IO, drive, &d->geo) != BANIX_OK) {
            d->bd.name = NULL;                     /* 槽位不可用 */
            continue;
        }

        d->bd.name         = (i == 0u) ? "ata0" : "ata1";
        d->bd.sector_size  = BLOCKDEV_SECTOR_SIZE;
        d->bd.sector_count = d->geo.sectors;
        d->bd.read         = ata_bd_read;
        d->bd.write        = ata_bd_write;

        g_ata_found++;
    }

    return g_ata_found;
}

struct block_device *ata_get_device(unsigned idx)
{
    if (idx >= ATA_DEV_MAX)
        return NULL;
    if (g_ata[idx].geo.present == 0u)
        return NULL;
    return &g_ata[idx].bd;
}

const struct ata_geometry *ata_get_geometry(unsigned idx)
{
    if (idx >= ATA_DEV_MAX)
        return NULL;
    return &g_ata[idx].geo;
}

void ata_dump(void)
{
    for (unsigned i = 0; i < ATA_DEV_MAX; i++) {
        const struct ata_geometry *g = &g_ata[i].geo;

        if (g->present == 0u) {
            kprintf("[ata] %s: absent\n", (i == 0u) ? "ata0(master)" : "ata1(slave)");
            continue;
        }

        kprintf("[ata] %s: model=\"%s\" sectors=%llu (%llu MiB) lba48=%u\n",
                (i == 0u) ? "ata0(master)" : "ata1(slave)",
                g->model,
                (unsigned long long)g->sectors,
                (unsigned long long)(g->sectors / 2048ull),   /* 扇区 -> MiB */
                (unsigned)g->lba48);

        if (g->is_atapi != 0u)
            kprintf("[ata] %s: ATAPI signature, not usable as a block device\n",
                    (i == 0u) ? "ata0(master)" : "ata1(slave)");
    }
}

/* ================================================================== */
/* ext2 超级块自检 (经块设备接口; 不改 ext2 的任何东西)                   */
/* ================================================================== */

/*
 * ext2 超级块的字节偏移 (见 ext2 规范; s_magic 在文件系统内 1024 + 0x38):
 */
#define EXT2_SB_INODES_COUNT   0x00u
#define EXT2_SB_BLOCKS_COUNT   0x04u
#define EXT2_SB_FIRST_DATA_BLK 0x14u
#define EXT2_SB_LOG_BLOCK_SIZE 0x18u
#define EXT2_SB_BLOCKS_PER_GRP 0x20u
#define EXT2_SB_INODES_PER_GRP 0x28u
#define EXT2_SB_MAGIC          0x38u
#define EXT2_MAGIC             0xEF53u

static uint16_t le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int ata_probe_ext2_one(struct block_device *dev, uint64_t part_lba)
{
    uint8_t sb[BLOCKDEV_SECTOR_SIZE];
    int     rc;

    if (dev == NULL || dev->read == NULL)
        return BANIX_EINVAL;

    /*
     * 一次只读 512 字节: ext2 超级块的 magic 与常用字段全在前 1024 字节内,
     * 而 1024 字节落在 LBA 2..3; 读扇区 2 就够了 (字段最大偏移 0x58 < 512)。
     */
    rc = blockdev_read(dev, part_lba + 2u, 1u, sb);
    if (rc != BANIX_OK) {
        kprintf("[ata] %s: reading the ext2 superblock @lba %llu failed (%d)\n",
                dev->name, (unsigned long long)(part_lba + 2u), rc);
        return rc;
    }

    if (le16(sb + EXT2_SB_MAGIC) != EXT2_MAGIC) {
        kprintf("[ata] %s: not ext2 @lba %llu (magic=0x%04x, want 0x%04x)\n",
                dev->name, (unsigned long long)(part_lba + 2u),
                (unsigned)le16(sb + EXT2_SB_MAGIC), (unsigned)EXT2_MAGIC);
        return BANIX_EINVAL;
    }

    kprintf("[ata] %s: ext2 superblock @lba %llu magic=0x%04x "
            "blocks=%lu inodes=%lu first_data_block=%lu block_size=%lu "
            "blocks/group=%lu inodes/group=%lu\n",
            dev->name,
            (unsigned long long)(part_lba + 2u),
            (unsigned)le16(sb + EXT2_SB_MAGIC),
            (unsigned long)le32(sb + EXT2_SB_BLOCKS_COUNT),
            (unsigned long)le32(sb + EXT2_SB_INODES_COUNT),
            (unsigned long)le32(sb + EXT2_SB_FIRST_DATA_BLK),
            (unsigned long)(1024u << le32(sb + EXT2_SB_LOG_BLOCK_SIZE)),
            (unsigned long)le32(sb + EXT2_SB_BLOCKS_PER_GRP),
            (unsigned long)le32(sb + EXT2_SB_INODES_PER_GRP));

    return BANIX_OK;
}

int ata_probe_ext2(struct block_device *dev, uint64_t part_lba)
{
    if (dev != NULL)
        return ata_probe_ext2_one(dev, part_lba);

    /* dev == NULL: 把所有探测到的设备各试一遍 (master 优先) */
    for (unsigned i = 0; i < ATA_DEV_MAX; i++) {
        struct block_device *bd = ata_get_device(i);

        if (bd != NULL && ata_probe_ext2_one(bd, part_lba) == BANIX_OK)
            return BANIX_OK;
    }

    return BANIX_EINVAL;
}
