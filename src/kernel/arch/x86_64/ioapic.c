/*
 * Banix — IOAPIC 驱动 (x86_64, 阶段 2)
 *
 * 见 ioapic.h 的位布局与 ISO 语义。
 *
 * 访问方式: IOREGSEL (0x00) 选寄存器, IOWIN (0x10) 读写。窗口地址来自 ACPI MADT
 * 的**物理**地址, 这里加 hhdm_offset 转虚拟后再 MMIO。MMIO 必须经 volatile
 * (io.h 的 mmio_read32/mmio_write32 已保证), 否则 -O2 会把寄存器读合并掉。
 */

#include <kernel/ioapic.h>

#include <kernel/acpi.h>
#include <kernel/apic.h>
#include <kernel/bootinfo.h>
#include <kernel/io.h>
#include <kernel/irq.h>

#include <stddef.h>
#include <stdint.h>

/* 重定向项位 (见 ioapic.h) */
#define RTE_MASK       (1u << 16)
#define RTE_LEVEL      (1u << 15)
#define RTE_ACTIVE_LOW (1u << 13)
#define RTE_VECTOR_MASK 0xffu

/* ISA 线的数量: 8259 只有 16 条线, 其余 GSI 由 PCI 等设备使用 */
#define ISA_IRQ_COUNT 16u

struct ioapic_dev {
    uint64_t virt;       /* 寄存器窗口的虚拟地址 */
    uint32_t gsi_base;
    uint32_t max_entry;  /* 最后一个合法的重定向项下标 (版本寄存器 bits[23:16]) */
    uint8_t  id;
};

static struct ioapic_dev g_io[IOAPIC_MAX];
static uint32_t g_io_count;
static uint8_t  g_dest;      /* 目标 APIC ID (BSP) */
static int      g_ready;

static uint32_t ioapic_read(const struct ioapic_dev *d, uint32_t reg)
{
    mmio_write32(d->virt + IOAPIC_IOREGSEL, reg);
    return mmio_read32(d->virt + IOAPIC_IOWIN);
}

static void ioapic_write(const struct ioapic_dev *d, uint32_t reg, uint32_t value)
{
    mmio_write32(d->virt + IOAPIC_IOREGSEL, reg);
    mmio_write32(d->virt + IOAPIC_IOWIN, value);
}

static struct ioapic_dev *ioapic_for_gsi(uint32_t gsi)
{
    for (uint32_t i = 0; i < g_io_count; i++) {
        if (gsi >= g_io[i].gsi_base && (gsi - g_io[i].gsi_base) <= g_io[i].max_entry)
            return &g_io[i];
    }
    return NULL;
}

static void rte_write(const struct ioapic_dev *d, uint32_t gsi, uint32_t low, uint32_t high)
{
    uint32_t index = gsi - d->gsi_base;

    ioapic_write(d, IOAPIC_REG_REDTBL + 2u * index, low);
    ioapic_write(d, IOAPIC_REG_REDTBL + 2u * index + 1u, high);
}

static uint32_t rte_read_low(const struct ioapic_dev *d, uint32_t gsi)
{
    uint32_t index = gsi - d->gsi_base;

    return ioapic_read(d, IOAPIC_REG_REDTBL + 2u * index);
}

int ioapic_init(void)
{
    const struct acpi_info *ai = acpi_get();
    uint32_t n;

    g_ready = 0;
    g_io_count = 0;

    if (!ai->madt_ok)
        return -1;

    n = ai->ioapic_count;
    if (n > IOAPIC_MAX)
        n = IOAPIC_MAX;

    for (uint32_t i = 0; i < n; i++) {
        uint64_t phys = ai->ioapics[i].phys;

        if (phys == 0)
            continue;

        struct ioapic_dev *d = &g_io[g_io_count];

        d->virt      = phys + g_bootinfo.hhdm_offset;
        d->gsi_base  = ai->ioapics[i].gsi_base;
        d->id        = ai->ioapics[i].id;

        /*
         * 版本寄存器: bits[7:0] = 版本 (QEMU 0x11/0x20), bits[23:16] = 项数-1。
         * 全 1 或版本号 0 都说明这个窗口读出来的不是 IOAPIC (地址错/没映射对),
         * 直接放弃 APIC 路径比拿着垃圾地址编程安全。
         */
        uint32_t ver = ioapic_read(d, IOAPIC_REG_VERSION);

        if (ver == 0xffffffffu || (ver & 0xffu) == 0u)
            return -1;

        d->max_entry = (ver >> 16) & 0xffu;
        g_io_count++;
    }

    if (g_io_count == 0)
        return -1;

    g_dest  = (uint8_t)lapic_id();
    g_ready = 1;

    /* 1) 先把所有重定向项屏蔽 (向量字段清 0, 反正进不来) */
    for (uint32_t i = 0; i < g_io_count; i++) {
        for (uint32_t e = 0; e <= g_io[i].max_entry; e++) {
            uint32_t reg = IOAPIC_REG_REDTBL + 2u * e;

            ioapic_write(&g_io[i], reg, RTE_MASK);
            ioapic_write(&g_io[i], reg + 1u, 0u);
        }
    }

    /*
     * 2) 按 ISO 编程 16 条 ISA 线 (保持屏蔽)。
     *    polarity/trigger 直接取 ISO flags 的 2 位原值, 见 ioapic.h 的说明 ——
     *    QEMU 的 PIT 项 flags = 0 -> active high + edge; 编成 level 会中断风暴。
     */
    for (uint32_t isa = 0; isa < ISA_IRQ_COUNT; isa++) {
        uint32_t gsi = acpi_isa_irq_to_gsi(isa);

        if (gsi >= IRQ_VECTOR_COUNT)
            continue;

        const uint16_t *fp = acpi_isa_irq_flags(isa);
        uint16_t flags = (fp != NULL) ? *fp : 0u;

        (void)ioapic_route(gsi, (uint8_t)(IRQ_VECTOR_BASE + gsi), flags, g_dest);
    }

    return 0;
}

int ioapic_present(void)
{
    return g_ready;
}

uint32_t ioapic_gsi_count(void)
{
    uint32_t total = 0;

    for (uint32_t i = 0; i < g_io_count; i++)
        total += g_io[i].max_entry + 1u;

    return total;
}

int ioapic_route(uint32_t gsi, uint8_t vector, uint16_t mps_flags, uint8_t dest)
{
    struct ioapic_dev *d = ioapic_for_gsi(gsi);

    if (d == NULL)
        return -1;

    uint32_t low = (uint32_t)vector;                       /* delivery=Fixed(0), destmode=Physical(0) */

    if ((mps_flags & 0x3u) == 0x3u)                        /* polarity: 3 = active low */
        low |= RTE_ACTIVE_LOW;

    if (((mps_flags >> 2) & 0x3u) == 0x3u)                 /* trigger: 3 = level */
        low |= RTE_LEVEL;

    low |= RTE_MASK;                                       /* 先屏蔽, 由 ioapic_unmask 放行 */

    rte_write(d, gsi, low, (uint32_t)dest << 24);

    return 0;
}

void ioapic_mask(uint32_t gsi)
{
    struct ioapic_dev *d = ioapic_for_gsi(gsi);

    if (d == NULL)
        return;

    rte_write(d, gsi, rte_read_low(d, gsi) | RTE_MASK, (uint32_t)g_dest << 24);
}

void ioapic_unmask(uint32_t gsi)
{
    struct ioapic_dev *d = ioapic_for_gsi(gsi);

    if (d == NULL)
        return;

    uint32_t low = rte_read_low(d, gsi);

    /*
     * 该 GSI 从没被编程过 (vector = 0): 先补一条默认项 (edge / active high,
     * dest = BSP)。否则"放行一条 vector 为 0 的重定向项"会投递向量 0 ——
     * 那正好是 #DE, 会被当成除零异常 panic。
     * 向量号照 APIC 路径的规则: 0x20 + GSI。
     */
    if ((low & RTE_VECTOR_MASK) == 0u) {
        uint32_t want = IRQ_VECTOR_BASE + gsi;

        if (want > 0xffu)
            return;
        low = want;
    }

    low &= ~RTE_MASK;
    rte_write(d, gsi, low, (uint32_t)g_dest << 24);
}

uint64_t ioapic_read_entry(uint32_t gsi)
{
    struct ioapic_dev *d = ioapic_for_gsi(gsi);

    if (d == NULL)
        return UINT64_MAX;

    uint32_t index = gsi - d->gsi_base;
    uint32_t low   = ioapic_read(d, IOAPIC_REG_REDTBL + 2u * index);
    uint32_t high  = ioapic_read(d, IOAPIC_REG_REDTBL + 2u * index + 1u);

    return ((uint64_t)high << 32) | (uint64_t)low;
}
