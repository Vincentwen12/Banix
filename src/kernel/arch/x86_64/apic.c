/*
 * Banix — Local APIC 驱动 (xAPIC, x86_64, 阶段 2)
 *
 * 见 apic.h 的地址空间与探测约定。
 *
 * 一个容易踩的坑: **不能**用"LAPIC ID 寄存器读到 0"来判断 APIC 不可用 ——
 * QEMU 的 BSP LAPIC ID 就是 0, 而"窗口没映射"在真的访问时是缺页异常 (#PF),
 * 不是静默读到 0。所以这里只做"写 SVR/TPR + 记下 ID", 可用性由 IOAPIC 那边
 * 读版本寄存器来证实 (它有固定的非零特征)。
 */

#include <kernel/apic.h>
#include <kernel/io.h>
#include <kernel/irq.h>

#include <stdint.h>

#define LAPIC_SVR_ENABLE (1u << 8)

static uint64_t g_base;
static uint32_t g_id;
static int      g_ready;
static int      g_pic_passthrough;

static void cpuid_leaf1(uint32_t out[4])
{
    __asm__ volatile ("cpuid"
                      : "=a"(out[0]), "=b"(out[1]), "=c"(out[2]), "=d"(out[3])
                      : "a"(1u), "c"(0u));
}

int apic_cpu_supported(void)
{
    uint32_t regs[4];

    cpuid_leaf1(regs);
    /* EDX bit9 = 片上 APIC。这一位为 0 时读 MSR_IA32_APIC_BASE 会 #GP, 必须先查它。 */
    return (regs[3] & (1u << 9)) != 0;
}

uint64_t apic_msr_base(void)
{
    return rdmsr(MSR_IA32_APIC_BASE) & 0x000ffffffffff000ull;
}

int apic_msr_enabled(void)
{
    return (int)((rdmsr(MSR_IA32_APIC_BASE) >> 11) & 1u);
}

int lapic_init(uint64_t virt_base)
{
    if (virt_base == 0)
        return -1;

    /*
     * 置 MSR bit11 使能 APIC。固件通常已经置位, 但 QEMU 的 LAPIC 也可能处于
     * 未使能状态; 这一位可写, 显式置位比"赌固件"可靠。保留基址与 BSP 位。
     */
    uint64_t msr = rdmsr(MSR_IA32_APIC_BASE);
    wrmsr(MSR_IA32_APIC_BASE, msr | (1ull << 11));

    g_base  = virt_base;
    g_ready = 0;

    /* APIC ID: bits[31:24] (0 是合法值, 见文件头) */
    g_id = mmio_read32(virt_base + LAPIC_REG_ID) >> 24;

    /* TPR=0: 不屏蔽任何优先级; SVR: bit8 使能 + spurious 向量 0xFF */
    mmio_write32(virt_base + LAPIC_REG_TPR, 0u);
    mmio_write32(virt_base + LAPIC_REG_SVR,
                 (uint32_t)(LAPIC_SVR_ENABLE | SPURIOUS_VECTOR));

    g_ready = 1;
    return 0;
}

void lapic_soft_off(void)
{
    if (g_base != 0)
        mmio_write32(g_base + LAPIC_REG_SVR, (uint32_t)SPURIOUS_VECTOR);  /* bit8 = 0 */

    g_ready = 0;
    g_pic_passthrough = 0;
}

/*
 * PIC 回退路径的 LAPIC 装配。
 * 为什么必需见 apic.h: 8259 的 INT 接在 LINT0 上, LINT0 被屏蔽 = 8259 中断全丢。
 */
int lapic_pic_passthrough(uint64_t virt_base)
{
    if (virt_base == 0)
        return -1;

    /* 1) MSR bit11: 硬件使能。未使能时 QEMU 的 MMIO 读返回 0xffffffff。 */
    uint64_t msr = rdmsr(MSR_IA32_APIC_BASE);

    wrmsr(MSR_IA32_APIC_BASE, msr | (1ull << 11));

    g_base = virt_base;
    g_ready = 0;                 /* 始终保持: 这不是 APIC 中断路径 */
    g_pic_passthrough = 0;

    g_id = mmio_read32(virt_base + LAPIC_REG_ID) >> 24;   /* 0 是合法 APIC ID */

    /* 2) TPR = 0: 不按优先级屏蔽任何中断 */
    mmio_write32(virt_base + LAPIC_REG_TPR, 0u);

    /* 3) SVR: 使能 APIC + spurious 向量 (与 APIC 路径同一套编码) */
    mmio_write32(virt_base + LAPIC_REG_SVR,
                 (uint32_t)(LAPIC_SVR_ENABLE | SPURIOUS_VECTOR));

    /* 4) 屏蔽 LAPIC 定时器: 固件可能留着它, 本路径用 PIT */
    mmio_write32(virt_base + LAPIC_REG_LVT_TIMER, LAPIC_LVT_MASKED);

    /* 5) 关键: LINT0 = ExtINT 且不屏蔽 -> 8259 的 INT 才能到 CPU */
    mmio_write32(virt_base + LAPIC_REG_LINT0, LAPIC_LVT_DM_EXTINT);

    g_pic_passthrough = 1;
    return 0;
}

void lapic_pic_kick(void)
{
    if (g_pic_passthrough)
        mmio_write32(g_base + LAPIC_REG_LINT0, LAPIC_LVT_DM_EXTINT);
}

int lapic_pic_ready(void)
{
    return g_pic_passthrough;
}

uint32_t lapic_reg_read(uint32_t offset)
{
    if (g_base == 0)
        return 0xffffffffu;

    return mmio_read32(g_base + offset);
}

int lapic_ready(void)
{
    return g_ready;
}

uint32_t lapic_id(void)
{
    return g_ready ? g_id : 0u;
}

void lapic_eoi(void)
{
    if (g_ready)
        mmio_write32(g_base + LAPIC_REG_EOI, 0u);
}
