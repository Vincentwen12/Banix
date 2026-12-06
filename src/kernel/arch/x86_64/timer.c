/*
 * Banix — PIT (8254) 定时器 (x86_64, 阶段 2)
 *
 * 见 timer.h 的频率/向量/回退约定。
 *
 * 两条路径都必须能 tick:
 *   APIC: IOAPIC 重定向项 (GSI = acpi_isa_irq_to_gsi(0), QEMU 上 = 2) -> 向量 0x22
 *   PIC : 8259 IRQ0 -> 向量 0x20
 * 这里只调 irq_register(gsi), 由中断核心把 GSI 折算成实际向量 —— 本文件不写死
 * 0x20/0x22, 避免"哪条路径都差一个向量号"。
 */

#include <kernel/timer.h>

#include <kernel/acpi.h>
#include <kernel/atomic.h>
#include <kernel/io.h>
#include <kernel/irq.h>
#include <kernel/kprintf.h>

#include <stddef.h>
#include <stdint.h>

/* PIT 输入时钟 (14.31818 MHz / 12) */
#define PIT_INPUT_HZ  1193182u
#define PIT_CH0_DATA  0x40u
#define PIT_CMD       0x43u

/* 控制字: 通道 0 | 先低后高 | 模式 3 (方波) | 二进制计数 */
#define PIT_CMD_CH0_MODE3 0x36u

/* PIT 接在 ISA IRQ0 上 (不是 GSI0 —— 中间隔着一层 ISO) */
#define TIMER_ISA_IRQ 0u

static atomic64_t g_ticks = { 0 };
static uint32_t g_hz;
static void (*volatile g_tick_hook)(uint64_t ticks);

/*
 * tick 处理函数。在中断上下文 (IF=0) 里执行:
 *   - 只做一次原子自增 + 可选的只读钩子调用;
 *   - **不打印** (见 timer.h: 100 Hz 打印会淹掉日志并破坏 boottest 的收尾判定);
 *   - **不 EOI**: EOI 由 isr_dispatch 在处理函数返回后统一发。
 */
static void timer_tick(uint64_t vector, void *ctx)
{
    (void)vector;
    (void)ctx;

    int64_t now = atomic64_fetch_add(&g_ticks, 1) + 1;

    void (*hook)(uint64_t) = g_tick_hook;
    if (hook != NULL)
        hook((uint64_t)now);
}

void timer_init(uint32_t hz)
{
    int64_t divisor;

    if (hz == 0u)
        hz = 100u;

    /* 四舍五入: 100 Hz -> (1193182+50)/100 = 11932 -> 实际 99.998 Hz */
    divisor = ((int64_t)PIT_INPUT_HZ + (int64_t)(hz / 2u)) / (int64_t)hz;
    if (divisor < 1)
        divisor = 1;
    if (divisor > 65536)
        divisor = 65536;

    outb(PIT_CMD, PIT_CMD_CH0_MODE3);
    outb(PIT_CH0_DATA, (uint8_t)((uint32_t)divisor & 0xffu));
    outb(PIT_CH0_DATA, (uint8_t)(((uint32_t)divisor >> 8) & 0xffu));

    /* 先把频率记下来: timer_ms() 依赖它, 且要在第一个 tick 到来前就可用 */
    g_hz = hz;

    uint32_t gsi = acpi_isa_irq_to_gsi(TIMER_ISA_IRQ);
    uint64_t vector = irq_vector_of_gsi(gsi);

    int rc = (gsi < IRQ_VECTOR_COUNT) ? irq_register(gsi, timer_tick, NULL) : -1;

    /* 打印在 kmain 的 sti 之前完成, 不会与中断输出交错 */
    kprintf("[timer] PIT ch0 mode3: %lu Hz (divisor=%lu, %s)\n",
            (unsigned long)hz, (unsigned long)(uint32_t)divisor,
            (rc == 0) ? "handler registered" : "HANDLER REGISTRATION FAILED");
    kprintf("[timer] tick: isa_irq=%lu gsi=%lu vector=0x%02lx\n",
            (unsigned long)TIMER_ISA_IRQ, (unsigned long)gsi,
            (unsigned long)vector);
}

uint64_t timer_ticks(void)
{
    return (uint64_t)atomic64_load(&g_ticks);
}

uint64_t timer_ms(void)
{
    uint32_t hz = g_hz;

    if (hz == 0u)
        return 0;

    return timer_ticks() * 1000u / (uint64_t)hz;
}

uint32_t timer_hz(void)
{
    return g_hz;
}

void timer_set_tick_hook(void (*fn)(uint64_t ticks))
{
    g_tick_hook = fn;
}
