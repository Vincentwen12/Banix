#ifndef BANIX_KERNEL_IRQ_H
#define BANIX_KERNEL_IRQ_H

#include <stdint.h>

/*
 * Banix — 中断子系统 (阶段 2) 对外接口。
 *
 * 向量布局 (与 IDT 一一对应):
 *   0x00-0x1F   CPU 异常          -> isr.S 的真实桩 (isr_stub_table)
 *   0x20-0x4F   GSI/IRQ 0..47     -> irq_stub_table, 每桩压**真实**向量号
 *   0x50-0xFE   未使用            -> isr_unexpected (打印后 panic)
 *   0xFF        LAPIC spurious    -> 专用门, 只 iretq (不 EOI、不 panic)
 *
 * GSI 与向量号的关系 (最容易搞错的一点):
 *   APIC 路径: vector = 0x20 + gsi          (IOAPIC 重定向项按此编程)
 *   PIC  路径: vector = 0x20 + isa_irq      (8259 的"线号"是 ISA IRQ, 不是 GSI)
 * 调用方一律只传 GSI, 由 irq_vector_of_gsi() 给出本机实际会用的向量号。
 * 例: PIT 接在 ISA IRQ0, QEMU 的 MADT 通过 ISO 把它覆盖成 GSI 2 —— APIC 路径下
 * tick 的向量是 0x22 而不是 0x20。写死 0x20 的表现就是"定时器永远不 tick, 而
 * 配置看起来完全正确"。
 *
 * 中断控制器由 irq_init() 决定并装配 (PIC 重映射 / 是否启用 LAPIC+IOAPIC);
 * 之后 irq_using_apic() 才返回有效结果。irq_init() 必须在 gdt_init()+idt_init()
 * 之后、任何 irq_register() 之前调用, 且必须在 intr_enable() 之前(所有打印都
 * 在开中断之前完成 —— 本模块自己不 sti)。
 */

#define IRQ_VECTOR_BASE  0x20u
#define IRQ_VECTOR_COUNT 48u          /* 向量 0x20..0x4F <-> GSI 0..47 */
#define SPURIOUS_VECTOR  0xFFu

/* 中断处理函数: 拿到向量号与注册时的 ctx。在中断上下文 (IF=0) 里执行,
 * 必须短小, 不得睡眠/阻塞, 不得调用可能加锁的函数 (见下方说明)。 */
typedef void (*irq_handler_t)(uint64_t vector, void *ctx);

/*
 * 装配中断控制器。做三件事:
 *   1. 8259 PIC 重映射到 0x20/0x28 并全屏蔽 (阶段 1 之前 master 在 0x08-0x0F,
 *      与 CPU 异常 8-15 向量冲突, 必须在开中断前解决);
 *   2. 探测 CPU/LAPIC/IOAPIC 与 MADT, 齐全则启用 LAPIC 并按 ACPI 的 IOAPIC
 *      地址与 ISO 编程重定向表 (全部保持屏蔽);
 *   3. 决定 irq_using_apic() 的结果。任何一步不满足就整体回退到 PIC。
 * 不启用中断 (不 sti), 不打印之外无副作用。
 */
void irq_init(void);

/*
 * 注册 GSI 的处理函数并解除屏蔽。返回 0 = 成功, -1 = 参数非法。
 * 覆盖(而不是拒绝)同一条线已有的处理函数: 单核 + 线独占, 重复注册视为修正。
 * 注册前会按 irq_vector_of_gsi() 把 GSI 折算成本机实际投递的向量号。
 */
int irq_register(uint64_t gsi, irq_handler_t fn, void *ctx);

/* 解除/施加某条 GSI 的屏蔽 (APIC: IOAPIC 重定向项 mask 位; PIC: 8259 IMR)。 */
void irq_unmask(uint64_t gsi);
void irq_mask(uint64_t gsi);

/* 按向量号发送 EOI。由 isr_dispatch 在处理函数返回后调用, 处理函数自己不要调。
 * 非 0x20..0x4F 的向量是 no-op (异常不需要 EOI)。PIC 路径下会处理 IRQ7/IRQ15
 * 伪中断 (读 ISR 判定, 假的就不发 EOI)。 */
void irq_eoi(uint64_t vector);

/* 1 = 走 APIC + IOAPIC; 0 = 走 8259 PIC 回退路径。irq_init() 之后才有效。 */
int irq_using_apic(void);

/* GSI -> 本机实际投递的向量号 (见文件头)。供 timer 等模块打日志/注册前自检。 */
uint64_t irq_vector_of_gsi(uint32_t gsi);

/*
 * 任意向量注册处理函数请用 idt.h 的 idt_register_handler() (它只写向量表, 不碰
 * 中断控制器); 本头文件只负责"GSI -> 处理函数 + 解除屏蔽"这一层抽象。
 */

/*
 * 从处理函数里输出一行诊断。
 *
 * 为什么不用 kprintf: kprintf/console 的输出路径允许加锁, 而"打断了一个正持锁
 * 输出中的上下文"再调 kprintf 就是自锁 (单核也一样)。kvprintf 是无锁、栈缓冲、
 * 可重入的格式化入口 (panic 路径用的就是它), 因此中断上下文只能用它。
 */
void irq_diag(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif /* BANIX_KERNEL_IRQ_H */
