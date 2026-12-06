/*
 * Banix — 8259A PIC 驱动 (x86_64, 阶段 2)
 *
 * 只做四件事: 重映射、屏蔽/解屏蔽、EOI (含伪中断判定)、全屏蔽。
 * 不启用中断 (不 sti) —— 那是 kmain 的决定。
 *
 * 时序 (硬性): pic_init() 必须在任何 pic_unmask() 之前完成。
 * 原因见 pic.h: 重映射前 master 的 IRQ0-7 落在向量 0x08-0x0F, 正好与 CPU 异常
 * 8-15 撞车; 此时开中断等于把 "IRQ 当成 #DF/#PF"。
 * 本文件用一个 g_ready 标志把这条约束变成"忘了就静默不开线", 而不是"忘了就崩"。
 */

#include <kernel/pic.h>
#include <kernel/io.h>

#include <stdint.h>

static int g_ready;

/* 读某片的 ISR: 先写 OCW3 (0x0B = 下次读 ISR), 再读数据口。 */
static uint8_t pic_read_isr(uint16_t cmd, uint16_t data)
{
    outb(cmd, PIC_OCW3_READ_ISR);
    return inb(data);
}

int pic_in_service(uint8_t irq)
{
    irq = (uint8_t)(irq & 0x0fu);

    if (irq < 8u)
        return (pic_read_isr(PIC1_CMD, PIC1_DATA) & (uint8_t)(1u << irq)) != 0;

    return (pic_read_isr(PIC2_CMD, PIC2_DATA) & (uint8_t)(1u << (irq - 8u))) != 0;
}

void pic_init(void)
{
    /*
     * 1) 先全屏蔽两片。
     *    此刻 0x21/0xA1 还是普通 OCW1 (掩码口), 写完才发 ICW1 进入初始化序列 ——
     *    顺序反了的话, 这条写会被当成 ICW2 (向量基址), 掩码反而没生效。
     */
    outb(PIC1_DATA, 0xFF);
    outb(PIC2_DATA, 0xFF);

    /* 2) ICW1: 0x11 = 需要 ICW4 + 级联 + 边沿触发 */
    outb(PIC1_CMD, 0x11); io_wait();
    outb(PIC2_CMD, 0x11); io_wait();

    /* 3) ICW2: 重映射向量基址 master -> 0x20, slave -> 0x28 */
    outb(PIC1_DATA, (uint8_t)PIC1_VECTOR_BASE); io_wait();
    outb(PIC2_DATA, (uint8_t)PIC2_VECTOR_BASE); io_wait();

    /* 4) ICW3: 级联关系 (master 的 IRQ2 接 slave; slave 的级联身份 = 2) */
    outb(PIC1_DATA, 0x04); io_wait();
    outb(PIC2_DATA, 0x02); io_wait();

    /* 5) ICW4: 8086/88 模式 (非 auto-EOI: EOI 必须由软件显式发) */
    outb(PIC1_DATA, 0x01); io_wait();
    outb(PIC2_DATA, 0x01); io_wait();

    /* 6) 初始化序列结束后 IMR 不保证是 0xFF, 再显式屏蔽一次 */
    outb(PIC1_DATA, 0xFF);
    outb(PIC2_DATA, 0xFF);

    g_ready = 1;
}

void pic_disable(void)
{
    /* 全屏蔽, 但**不动**向量基址: 万一以后要从 APIC 回退到 PIC, 重映射状态还在 */
    outb(PIC1_DATA, 0xFF);
    outb(PIC2_DATA, 0xFF);
}

uint16_t pic_get_imr(void)
{
    if (!g_ready)
        return 0xffffu;   /* 还没重映射: 报"全屏蔽"而不是虚假的放行 */

    /*
     * 0x21/0xA1 (A0=1) 读回来的**一定**是 IMR: OCW3 的读寄存器选择只作用于
     * A0=0 的地址 (读 IRR/ISR)。所以这里不需要先复位 read_reg_select。
     */
    return (uint16_t)((uint16_t)inb(PIC1_DATA) | ((uint16_t)inb(PIC2_DATA) << 8));
}

void pic_mask(uint8_t irq)
{
    if (!g_ready)
        return;

    irq = (uint8_t)(irq & 0x0fu);

    if (irq < 8u) {
        outb(PIC1_DATA, (uint8_t)(inb(PIC1_DATA) | (uint8_t)(1u << irq)));
    } else {
        outb(PIC2_DATA, (uint8_t)(inb(PIC2_DATA) | (uint8_t)(1u << (irq - 8u))));
    }
}

void pic_unmask(uint8_t irq)
{
    if (!g_ready)
        return;

    irq = (uint8_t)(irq & 0x0fu);

    if (irq < 8u) {
        outb(PIC1_DATA, (uint8_t)(inb(PIC1_DATA) & (uint8_t)~(1u << irq)));
        return;
    }

    /* slave 的线要能进来, master 的级联线 (IRQ2) 必须先放开 */
    outb(PIC1_DATA, (uint8_t)(inb(PIC1_DATA) & (uint8_t)~(1u << 2)));
    outb(PIC2_DATA, (uint8_t)(inb(PIC2_DATA) & (uint8_t)~(1u << (irq - 8u))));
}

void pic_eoi(uint8_t irq)
{
    irq = (uint8_t)(irq & 0x0fu);

    if (irq >= 8u) {
        /*
         * IRQ15 伪中断: 从片的 ISR bit7 未置位说明这个"中断"是 8259 的
         * 无效向量 (常见于级联边沿的毛刺)。此时**不能**给从片发 EOI ——
         * 发出去会把从片真正在服务的某条线一起清掉, 那条线就再也收不到中断了。
         * 只对 master 发 EOI (从片根本没真的上报过)。
         */
        if (irq == 15u && !pic_in_service(15u)) {
            outb(PIC1_CMD, PIC_EOI);
            return;
        }
        outb(PIC2_CMD, PIC_EOI);
        outb(PIC1_CMD, PIC_EOI);
        return;
    }

    /* IRQ7 伪中断: ISR bit7 未置位 -> 一个 EOI 都不发 */
    if (irq == 7u && !pic_in_service(7u))
        return;

    outb(PIC1_CMD, PIC_EOI);
}
