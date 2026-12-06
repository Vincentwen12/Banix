#ifndef BANIX_KERNEL_IOAPIC_H
#define BANIX_KERNEL_IOAPIC_H

#include <stdint.h>

/*
 * Banix — IOAPIC (阶段 2)
 *
 * 地址空间约定: 与 apic.h 相同 —— ACPI MADT 给的是**物理**地址, 本模块内部
 * 加 g_bootinfo.hhdm_offset 转成虚拟地址后再 MMIO 访问。
 *
 * 编程范围 (阶段 2 够用且不过度设计):
 *   - 先把所有重定向项屏蔽;
 *   - 按 ACPI 的 ISO 把 16 条 ISA 线 (ISA IRQ0..15 -> GSI, 带 polarity/trigger)
 *     编程好, 但**保持屏蔽**;
 *   - 之后 irq_unmask(gsi) 只清 mask 位; 若该 GSII 的重定向项还没编程过
 *     (vector 字段为 0), 先补一条默认项 (edge/active-high, dest=BSP) 再放行 ——
 *     避免"向量 0 的中断"。
 *
 * 重定向项位布局 (IFS/Intel 82093AA):
 *   low : [7:0] vector | [10:8] delivery=000=Fixed | [11] destmode=0=Physical
 *         | [12] status(RO) | [13] polarity(1=active low) | [14] remote IRR(RO)
 *         | [15] trigger(1=level) | [16] mask(1=masked)
 *   high: [63:56] destination APIC ID (physical)
 *
 * polarity/trigger 一律取自 ISO flags 的 2 位原值:
 *   flags[1:0] == 3 -> active low;  flags[3:2] == 3 -> level。
 * bus default(0) 与显式 1 在 ISA 上同义 (default = active high / edge)。
 * 对 QEMU 的 PIT (ISO flags = 0) 就是 active-high + edge —— 编成 level 会立刻
 * 变成中断风暴。
 */

#define IOAPIC_MAX 4

#define IOAPIC_IOREGSEL 0x00u
#define IOAPIC_IOWIN    0x10u

#define IOAPIC_REG_ID      0x00u
#define IOAPIC_REG_VERSION 0x01u
#define IOAPIC_REG_REDTBL  0x10u   /* 第 n 项 = 0x10 + 2n */

/*
 * 按 acpi_get() 装配所有 IOAPIC 并编程 ISA 重定向项。
 * 返回 0 = 成功 (至少一个 IOAPIC 可用); -1 = 失败 (调用方回退 PIC)。
 * 成功时所有 pin 都是屏蔽状态, 需要哪条线再由 irq_unmask() 放行。
 */
int ioapic_init(void);

/* 是否有可用的 IOAPIC (ioapic_init 成功后为 1)。 */
int ioapic_present(void);

/* 可编程的 GSI 总数 (各 IOAPIC 的重定向项数之和, 按 gsi_base 归一)。 */
uint32_t ioapic_gsi_count(void);

/*
 * 编程一条重定向项, 结果**保持屏蔽** (由 irq_unmask 放行)。
 * mps_flags 为 ISO 原始 flags (0 = bus default)。dest 为 APIC ID。
 * 返回 0 = 成功, -1 = 该 GSI 不归任何已知 IOAPIC 管。
 */
int ioapic_route(uint32_t gsi, uint8_t vector, uint16_t mps_flags, uint8_t dest);

/* 放行/屏蔽某条 GSI (清/置 mask 位)。 */
void ioapic_unmask(uint32_t gsi);
void ioapic_mask(uint32_t gsi);

/*
 * 读回一条重定向项的完整 64 位值 (诊断/自检用: 直接确认 mask 位真的被清掉了、
 * vector 字段真的是 0x20+GSI)。返回值: 高 32 位 = RTE high, 低 32 位 = RTE low;
 * 该 GSI 不属于任何已知 IOAPIC 时返回 UINT64_MAX (调用方注意区分)。
 */
uint64_t ioapic_read_entry(uint32_t gsi);

#endif /* BANIX_KERNEL_IOAPIC_H */
