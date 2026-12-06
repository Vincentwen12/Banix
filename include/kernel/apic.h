#ifndef BANIX_KERNEL_APIC_H
#define BANIX_KERNEL_APIC_H

#include <stdint.h>

/*
 * Banix — Local APIC (xAPIC, 阶段 2)
 *
 * 地址空间约定: 本模块接收的是 **已经加过 HHDM 偏移的虚拟地址**。
 * 调用方 (irq_init) 负责把 ACPI MADT 里的物理地址转成虚拟地址 ——
 * 即 lapic_phys + g_bootinfo.hhdm_offset。
 *
 * 探测顺序 (两者都要看):
 *   1. CPUID leaf 1, EDX bit9  = 片上是否有 APIC;
 *   2. MSR_IA32_APIC_BASE (0x1B) bit11 = 固件当前是否已使能。
 * 固件没使能 (bit11=0) 不算"没有 APIC": 这一位是可写的, lapic_init() 会置上它。
 *
 * 只用 xAPIC MMIO 窗口 (不碰 x2APIC MSR 模式): 阶段 2 单核 + 地址已被 HHDM 覆盖,
 * MMIO 是最省事且与 MADT/IOAPIC 完全一致的一条路。
 */

/* LAPIC 寄存器偏移 (xAPIC) */
#define LAPIC_REG_ID        0x020u   /* bits[31:24] = APIC ID */
#define LAPIC_REG_TPR       0x080u   /* 任务优先级 */
#define LAPIC_REG_EOI       0x0B0u   /* 写 0 即 EOI */
#define LAPIC_REG_SVR       0x0F0u   /* bit8 = APIC 使能, bits[7:0] = spurious 向量 */
#define LAPIC_REG_LVT_TIMER 0x320u   /* LVT 定时器 */
#define LAPIC_REG_LINT0     0x350u   /* LINT0: PC 上接 8259 的 INT 输出 */
#define LAPIC_REG_LINT1     0x360u   /* LINT1: 通常接 NMI */

/* LVT 位域 */
#define LAPIC_LVT_MASKED      0x00010000u   /* bit16 = 屏蔽 */
#define LAPIC_LVT_DM_EXTINT   0x00000700u   /* bits[10:8] = 0b111 = ExtINT (不屏蔽) */

/* CPUID/MSR 层面的探测。1 = 有片上 APIC (与是否已使能无关)。 */
int apic_cpu_supported(void);

/* MSR_IA32_APIC_BASE 里报告的物理基址 (诊断用); 读完即返回, 无副作用。 */
uint64_t apic_msr_base(void);

/* 1 = MSR bit11 当前已置位 (固件已使能 APIC)。 */
int apic_msr_enabled(void);

/*
 * 使能并初始化 LAPIC: 置 MSR bit11、TPR=0、SVR = bit8 | SPURIOUS_VECTOR。
 * virt_base 必须是 LAPIC MMIO 的虚拟地址 (物理 + hhdm_offset)。
 * 返回 0 = 成功; -1 = 窗口读不到合理值 (视为不可用, 调用方回退 PIC)。
 */
int lapic_init(uint64_t virt_base);

/*
 * PIC 回退路径专用的 LAPIC 装配 (不要让 APIC 路径调它)。
 *
 * 为什么 PIC 路径也要配 LAPIC: PC 上 8259 的 INT 输出接在 **LAPIC 的 LINT0** 上,
 * 不是直接接 CPU 的 INTR。LAPIC 在"APIC 已使能 (MSR bit11=1) 且 LINT0 被屏蔽"时
 * 会**丢光**所有 8259 中断 (QEMU: apic_accept_pic_intr() 在此条件下返回 0, 进而
 * apic_update_irq() 会清掉 CPU_INTERRUPT_HARD —— 而 8259 的 INT 线一直是高的,
 * 不会再产生新边沿, 于是这个中断永久丢失)。症状就是"PIC 全放行了却一个 tick 都没有"。
 *
 * 本函数做四件事 (全部是"恢复 8259 投递能力"所必需):
 *   1. 置 MSR bit11: 硬件使能 APIC (未使能时 MMIO 读会返回 0xffffffff);
 *   2. TPR = 0: 不按优先级屏蔽;
 *   3. SVR = bit8 | spurious 向量: 标准"APIC 使能 + 8259 管中断"配置;
 *   4. **LINT0 = ExtINT 且不屏蔽** —— 这一条才是关键。
 * 另外屏蔽 LVT 定时器: 固件可能留着它在跑, 本路径用 PIT, 不要多一个中断源。
 *
 * 返回 0 = 已配置; -1 = virt_base 无效。不改变 lapic_ready() 的语义 (仍为 0)。
 */
int lapic_pic_passthrough(uint64_t virt_base);

/*
 * 重新写一次 LINT0 (值不变)。
 * 8259 的 INT 线在我们把 LINT0 配好之前就可能已经是高的; QEMU 在写 LVT LINT0 时
 * 会重新评估 PIC 线路 (apic_check_pic -> apic_deliver_pic_intr), 所以放行某条 PIC
 * 线之后踢一下这一脚, 能保证这次放行一定被看到, 而不是等下一个(可能不会到来的)边沿。
 */
void lapic_pic_kick(void);

/* 1 = lapic_pic_passthrough() 已成功配置 (PIC 回退路径正在用 LINT0/ExtINT)。 */
int lapic_pic_ready(void);

/* 读任意 LAPIC 寄存器 (诊断/自检: 直接看 LINT0/SVR/TPR 的真实值)。
 * 未初始化时返回 0xffffffff。x2APIC 模式下 MMIO 读会返回 0xffffffff。 */
uint32_t lapic_reg_read(uint32_t offset);

/* 关掉 APIC 的中断投递能力 (清 SVR bit8)。用于"LAPIC 已开但 IOAPIC 不可用"的
 * 回退: 不这么做的话, 关掉 LAPIC 之外的路径也不通, 会变成一条中断都没有。 */
void lapic_soft_off(void);

/* 是否已成功初始化 (lapic_init 成功后为 1)。 */
int lapic_ready(void);

/* 本 CPU 的 APIC ID (IOAPIC 重定向项的 destination 字段用它)。未 ready 时返回 0。 */
uint32_t lapic_id(void);

/* 写 LAPIC EOI 寄存器。未 ready 时 no-op。 */
void lapic_eoi(void);

#endif /* BANIX_KERNEL_APIC_H */
