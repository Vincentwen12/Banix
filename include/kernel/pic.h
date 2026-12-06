#ifndef BANIX_KERNEL_PIC_H
#define BANIX_KERNEL_PIC_H

#include <stdint.h>

/*
 * Banix — 8259A PIC (阶段 2)
 *
 * 为什么必须重映射: PC 上电后 8259 的默认向量基址是 master 0x08 / slave 0x70,
 * 而 0x08-0x0F 正好是 CPU 异常 #DF/#TS/#NP/#SS/#GP/#PF —— 不重映射就开中断,
 * 一个 IRQ 会伪装成"双重故障/缺页", 现场完全是错的。因此本模块在初始化时:
 *   1. 先把两片全部屏蔽 (重映射期间绝不能让 IRQ 冒出来);
 *   2. ICW1..ICW4 重映射 master -> 0x20, slave -> 0x28;
 *   3. 再屏蔽一次 (ICW 之后不依赖 IMR 的初值)。
 * 这一切都发生在 intr_enable() 之前 (由 irq_init() 调用)。
 */

#define PIC1_CMD   0x20u
#define PIC1_DATA  0x21u
#define PIC2_CMD   0xA0u
#define PIC2_DATA  0xA1u

#define PIC_EOI    0x20u
#define PIC_OCW3_READ_ISR 0x0Bu

/* 重映射后的向量基址 (与 irq.h 的 IRQ_VECTOR_BASE 一致) */
#define PIC1_VECTOR_BASE 0x20u
#define PIC2_VECTOR_BASE 0x28u

/* 重映射 + 全屏蔽。可重复调用。 */
void pic_init(void);

/* 屏蔽/解除屏蔽某条 ISA IRQ (0..15)。解除 slave (8..15) 时会顺带打开级联线 IRQ2。 */
void pic_mask(uint8_t irq);
void pic_unmask(uint8_t irq);

/* 全屏蔽 (切到 APIC 路径后调用, 保证 8259 一条线都不会冒出来)。 */
void pic_disable(void);

/*
 * 当前两片 IMR 的原始值: 低字节 = master (0x21), 高字节 = slave (0xA1)。
 *
 * 为什么可靠: 数据口地址 0x21/0xA1 读回来**永远**是 IMR —— 8259 的 OCW3 读寄存器
 * 选择 (IRR/ISR) 只影响 A0=0 的地址 (0x20/0xA0), 不影响 A0=1。QEMU 的实现同样是
 * "addr == 1 -> s->imr" (hw/intc/i8259.c)。所以这个值是"哪条线被放行了"的直接证据,
 * irq_unmask/irq_mask 会把它打出来。
 * 未初始化 (pic_init 之前) 返回 0xffff (等价于"全屏蔽", 而不是假装没屏蔽)。
 */
uint16_t pic_get_imr(void);

/* 该 IRQ 的 ISR 位是否置位 (OCW3=0x0B 读 ISR)。伪中断判定用。 */
int pic_in_service(uint8_t irq);

/*
 * 发 EOI, 并处理两种经典伪中断:
 *   IRQ7  伪中断: ISR bit7 未置位 -> 一个 EOI 都不发 (发了会影响真正的 IRQ 优先级);
 *   IRQ15 伪中断: 从片 ISR bit7 未置位 -> 只对 master 发 EOI。
 * 真实中断按"从片先于主片"的顺序发。
 */
void pic_eoi(uint8_t irq);

#endif /* BANIX_KERNEL_PIC_H */
