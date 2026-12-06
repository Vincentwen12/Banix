#ifndef BANIX_KERNEL_ACPI_H
#define BANIX_KERNEL_ACPI_H

#include <stdbool.h>
#include <stdint.h>

/*
 * Banix — ACPI 表解析 (阶段 2): RSDP -> RSDT/XSDT -> MADT (APIC)。
 *
 * 接口已冻结, arch-int 按这里的签名调用。用法:
 *
 *     acpi_init();                     // 启动早期调用一次, 永远不会 panic
 *     const struct acpi_info *ai = acpi_get();
 *     if (!ai->madt_ok) {              // 回退到 8259 PIC 路径
 *         ...
 *     }
 *     uint32_t gsi = acpi_isa_irq_to_gsi(0);            // QEMU pc: 0 -> 2
 *     const uint16_t *f = acpi_isa_irq_flags(0);        // 无覆盖时为 NULL
 *
 * 为什么 ISO (Interrupt Source Override) 是硬需求:
 *   QEMU `-M pc` 的 MADT 里带一条 ISA IRQ0 -> GSI2 的覆盖项。不解析它就会把
 *   PIT 编到 GSI0, 而 GSI0 在 QEMU 上没有接 PIT —— 配置看起来完全正确, 定时器
 *   却永远不 tick。所有 ISA 线的 IRQ 都必须先过 acpi_isa_irq_to_gsi()。
 *
 * !! 地址空间约定, 不要搞混 !!
 *   下面 acpi_info 里的 lapic_phys / ioapics[].phys 都是 **物理地址**。
 *   访问它们 (LAPIC MMIO 窗口 / IOAPIC 寄存器窗口) 之前, 使用方必须自己加
 *   g_bootinfo.hhdm_offset 转成虚拟地址: phys + hhdm_offset。
 *   只有 g_bootinfo.rsdp_address 例外 —— 见 src/kernel/acpi/madt.c 顶部注释。
 */

/* 静态数组上限 (内核里没有堆, 一律定长)。超出的条目会被静默丢弃并计数在
 * dropped_* 里, 绝不允许越界写。 */
#define ACPI_MAX_IOAPICS 4
#define ACPI_MAX_ISOS    16

/*
 * 解析结果。madt_ok == false 表示"没有任何可用信息": 结构被整体清零,
 * 调用方必须回退到 PIC 路径, 不能读其余字段。
 * madt_ok == true 时, 其余字段的含义见各自注释。
 */
struct acpi_info {
    bool     madt_ok;

    /*
     * Local APIC 的 8 位物理地址 (xAPIC MMIO 窗口, 通常 0xfee00000)。
     *
     * 注意它来自 MADT **头部偏移 36** 的 Local APIC Address 字段 —— 不是来自
     * type 0 记录 (按 ACPI 规范, type 0 "Processor Local APIC" 记录里只有
     * ACPI ID / APIC ID / flags, 没有地址)。处理器个数不在本结构里 ——
     * 阶段 2 只需要地址, MP 表发现属于后续阶段。
     */
    uint64_t lapic_phys;

    /*
     * flags bit0 = PCAT_COMPAT: 本机除 APIC 之外还存在双 8259 PIC。
     * (低两位的 bit1 是保留位, 一律按 0 读。)
     */
    uint8_t  madt_flags;

    /* 第一条 type 0 Processor Local APIC 记录的 flags 原值。
     * 该条记录不存在时为 0。x86 上 bit0/bit1 (enabled/online capable) 恒为 1。 */
    uint8_t  lapic_flags;

    /* 保留了哪一版 RSDP: 0 = 压根没走到 (无 RSDP/校验失败), 否则为 RSDP rev。 */
    uint8_t  rsdp_revision;

    /* IOAPIC 列表 (按 MADT 中出现的顺序, 最多 ACPI_MAX_IOAPICS 个)。 */
    uint32_t ioapic_count;
    struct {
        uint8_t  id;        /* IOAPIC 硬件 ID (重定向项里的 dest 字段用它) */
        uint64_t phys;      /* **物理地址** 的 IOAPIC 寄存器窗口 */
        uint32_t gsi_base;  /* 本 IOAPIC 负责的 GSI 区间起点 (QEMU pc: 0) */
    } ioapics[ACPI_MAX_IOAPICS];

    /*
     * Interrupt Source Override 列表 (最多 ACPI_MAX_ISOS 条)。
     * source 是 ISA IRQ, gsi 是它实际接到的 GSI; flags 是原始 flags,
     * 位域定义见 acpi_isa_irq_flags() 上方注释。
     */
    uint32_t iso_count;
    struct {
        uint8_t  bus;       /* 总线, QEMU pc 上恒为 0 (ISA) */
        uint8_t  source;    /* ISA IRQ 号 */
        uint32_t gsi;       /* 覆盖后的 GSI */
        uint16_t flags;     /* MPS INTI flags, 原始值 */
    } isos[ACPI_MAX_ISOS];

    /* 诊断计数: 因为超出静态上限而被丢弃的条目数 (0 表示没丢)。 */
    uint32_t dropped_ioapics;
    uint32_t dropped_isos;
};

/*
 * 解析 RSDP -> RSDT/XSDT -> MADT 并把结果放进内部静态存储。
 *
 * 契约 (重要): 任何一步失败都只是 madt_ok = false + 结构清零, **绝不 panic** ——
 * 上层据此回退到 PIC。可重入性: 非线程安全, 但可反复调用, 每次从头重新解析。
 */
void acpi_init(void);

/* 返回内部静态结果 (绝不为 NULL, 即使从未调用过 acpi_init 也是全零结构)。 */
const struct acpi_info *acpi_get(void);

/*
 * ISA IRQ -> GSI, 应用 ISO 覆盖。
 *   有 source == isa_irq 的覆盖项 -> 返回该覆盖项的 gsi
 *   没有任何覆盖项               -> 原样返回 isa_irq
 * 拼 IOAPIC 重定向项时应先取 GSI, 再用 acpi_isa_irq_flags() 取 polarity/trigger。
 */
uint32_t acpi_isa_irq_to_gsi(uint32_t isa_irq);

/*
 * 取某条 ISA IRQ 的 ISO 原始 flags 的地址 (arch-int 拼 IOAPIC 重定向项用)。
 * 返回 NULL 表示这条 ISA IRQ 没有任何覆盖 (此时用 IOAPIC 的默认
 * polarity = active high / trigger = edge, 见下)。
 *
 * flags (MPS INTI flags, ACPI 5.2+ 6.2.2.3) 位域:
 *   bits[1:0] polarity
 *       0 = bus default      (对 ISA 总线 = active high)
 *       1 = active high
 *       2 = reserved (按 bus default 处理)
 *       3 = active low
 *   bits[3:2] trigger mode
 *       0 = bus default      (对 ISA 总线 = edge)
 *       1 = edge
 *       2 = reserved (按 bus default 处理)
 *       3 = level
 *
 * 返回的是内部静态存储里原值的地址, 只读使用, 不要写。它随下一次 acpi_init()
 * 失效。返回值非 NULL 但 (*返回值 & 3) == 0 时, 仍需按总线默认值解释 ——
 * 取法建议 (arch-int 可直接照抄):
 *
 *     uint16_t f = acpi_isa_irq_flags(irq) ? *acpi_isa_irq_flags(irq) : 0;
 *     unsigned pol = f & 0x3u;            // 0 -> active high (8042 编码 0)
 *     unsigned trg = (f >> 2) & 0x3u;     // 0 -> edge        (8042 编码 0)
 *
 * 注意: 不要 "算" (f & 3) == 3 之类的特例, 直接把 2 位原值映射到 IOAPIC RTE 的
 * polarity/trigger 字段即可 —— bus default(0) 与显式值 1/3 在 ISA 上同义。
 */
const uint16_t *acpi_isa_irq_flags(uint32_t isa_irq);

#endif /* BANIX_KERNEL_ACPI_H */
