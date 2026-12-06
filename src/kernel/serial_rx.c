/*
 * Banix — COM1 串口接收 (阶段 6)
 *
 * serial.c 只负责发送 (轮询 THR); 接收在这里: 16550 的"收到数据"中断 (IRQ4) 优先,
 * 注册失败则退化为轮询。两条路径都只是把硬件 FIFO 里的字节搬进一个 256 字节的
 * 环形缓冲, 再喂给控制台行规程 (console_in_push)。
 *
 * 三条硬约束:
 *   1. **绝不 panic**: IRQ 注册失败只打印一行并退化为轮询 (没有键盘也照样能启动);
 *   2. **环满丢弃并计数**, 绝不覆盖尚未读走的数据;
 *   3. 本文件**不取自旋锁、不在搬运路径打印** —— 因为 serial_rx_poll() 会在中断
 *      上下文里跑 (IRQ4 处理函数 / tick 钩子)。互斥用 cli/sti (见下面 lock 的注释)。
 *
 * 缓冲区语义: 单生产者 (中断或轮询) -> 单消费者 (serial_rx_getc)。
 * 生产侧有两个入口 (ISR 与线程里的轮询), 单核上会互相打断, 所以入队那几行必须
 * 关中断跑完; 消费侧同样关中断读取, 保证 head/tail/count 三者一致。
 */

#include <kernel/serial.h>

#include <kernel/acpi.h>
#include <kernel/console.h>
#include <kernel/io.h>
#include <kernel/irq.h>
#include <kernel/kprintf.h>
#include <kernel/timer.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* COM1 寄存器组 (端口 = COM1_BASE + 偏移) */
#define COM1_BASE        0x3F8u
#define COM1_RBR         0u            /* 读: 接收缓冲 */
#define COM1_IER         1u            /* 写: 中断使能 */
#define COM1_LSR         5u            /* 读: 线路状态 */

#define LSR_DATA_READY   0x01u         /* bit0: 收到一个字节 */
#define IER_RX_AVAILABLE 0x01u         /* 只开"收到数据可用"中断; TX 仍是轮询 */

/* COM1 在 ISA IRQ4 上。经 acpi_isa_irq_to_gsi 折算而不是写死 4 —— 与 timer.c 同理:
 * MADT 里的 ISO 可能把 ISA 线号改掉, 写死会得到"配置看起来全对但不来中断"。 */
#define SERIAL_ISA_IRQ   4u

/* 一次批量搬运的字节数: 16550 FIFO 最多 16 字节 + 移位寄存器 1 字节, 32 足够;
 * 外层再循环直到 LSR 不再报告有数据, 保证 FIFO 一定被抽干 (边沿触发的中断若
 * 不抽干, 剩下的数据要等下一个字节才会重触发)。 */
#define RX_BATCH 32u

static uint8_t  g_ring[SERIAL_RX_BUF_SIZE];
static uint32_t g_head;
static uint32_t g_tail;
static uint32_t g_count;
static uint64_t g_dropped;
static int      g_using_irq;
static void (*volatile g_tick_next)(uint64_t ticks);

/* ------------------------------------------------------------------ */
/* 低层依赖 (weak 定义: 只为宿主机单元测试能整体替换; 内核里没有别的定义) */
/* ------------------------------------------------------------------ */

uint8_t  serial_rx_inb(uint16_t port);
void     serial_rx_outb(uint16_t port, uint8_t value);
uint64_t serial_rx_lock(void);
void     serial_rx_unlock(uint64_t flags);

__attribute__((weak)) uint8_t serial_rx_inb(uint16_t port)
{
    return inb(port);
}

__attribute__((weak)) void serial_rx_outb(uint16_t port, uint8_t value)
{
    outb(port, value);
}

/*
 * 临界区: 用关中断 (cli/sti) 而不是自旋锁 ——
 *   - 中断上下文里**不能**取锁 (spinlock.h 规则 1: 单核上会自锁), 而关中断既够用
 *     又不可能死锁;
 *   - 嵌套调用是安全的: 内层 intr_save 拿到 IF=0, 内层 restore 仍然是 cli,
 *     外层 restore 才真正开中断。
 */
__attribute__((weak)) uint64_t serial_rx_lock(void)
{
    return intr_save();
}

__attribute__((weak)) void serial_rx_unlock(uint64_t flags)
{
    intr_restore(flags);
}

/* ------------------------------------------------------------------ */
/* 环形缓冲 (调用方必须已持有临界区)                                   */
/* ------------------------------------------------------------------ */

static void rx_put_locked(uint8_t b)
{
    if (g_count >= SERIAL_RX_BUF_SIZE) {
        g_dropped++;                 /* 满: 丢弃新字节, 保住尚未读走的数据 */
        return;
    }
    g_ring[g_head] = b;
    g_head = (g_head + 1u) % SERIAL_RX_BUF_SIZE;
    g_count++;
}

/* ------------------------------------------------------------------ */
/* IRQ4 处理函数                                                       */
/* ------------------------------------------------------------------ */

static void serial_rx_isr(uint64_t vector, void *ctx)
{
    (void)vector;
    (void)ctx;

    /* 只搬运: 不加锁、不打印 (EOI 由 isr_dispatch 统一发)。 */
    serial_rx_poll();
}

/* ------------------------------------------------------------------ */
/* 对外接口                                                            */
/* ------------------------------------------------------------------ */

void serial_rx_init(void)
{
    /* 复位状态 (可重复调用) */
    const uint64_t flags = serial_rx_lock();
    g_head = 0;
    g_tail = 0;
    g_count = 0;
    g_dropped = 0;
    serial_rx_unlock(flags);

    const uint64_t gsi = (uint64_t)acpi_isa_irq_to_gsi(SERIAL_ISA_IRQ);
    const int rc = (gsi < IRQ_VECTOR_COUNT) ? irq_register(gsi, serial_rx_isr, NULL) : -1;

    if (rc == 0) {
        g_using_irq = 1;
        /* 只开 bit0: 收到数据 + (FIFO 已使能时的) 字符超时中断共用这一位。
         * 不开 THR 空中断 —— 发送仍是 serial.c 的轮询。 */
        serial_rx_outb(COM1_BASE + COM1_IER, IER_RX_AVAILABLE);
        kprintf("[serial-rx] COM1 rx: isa_irq=%lu gsi=%lu -> IRQ mode (IER=0x%02x)\n",
                (unsigned long)SERIAL_ISA_IRQ, (unsigned long)gsi,
                (unsigned)IER_RX_AVAILABLE);
    } else {
        g_using_irq = 0;
        /* 退化路径: IER 保持 serial_init() 写的 0, 靠 poll (读方自取 / 可选 tick 兜底) */
        serial_rx_outb(COM1_BASE + COM1_IER, 0x00);
        kprintf("[serial-rx] COM1 rx: IRQ registration failed (isa_irq=%lu gsi=%lu)"
                " -> POLLING mode (input still works via serial_rx_getc/poll)\n",
                (unsigned long)SERIAL_ISA_IRQ, (unsigned long)gsi);
    }
}

void serial_rx_poll(void)
{
    for (;;) {
        uint8_t  batch[RX_BATCH];
        uint32_t n = 0;

        /*
         * 1) 在临界区里把 FIFO 抽到本地批量缓冲。
         *    占着关中断的时间只有端口 I/O 与内存拷贝, 不打印、不回调。
         */
        const uint64_t flags = serial_rx_lock();
        while (n < RX_BATCH) {
            if ((serial_rx_inb(COM1_BASE + COM1_LSR) & LSR_DATA_READY) == 0u)
                break;
            batch[n++] = serial_rx_inb(COM1_BASE + COM1_RBR);
        }
        /* 2) 同一临界区内入队: head 的读-改-写必须整体原子 */
        for (uint32_t i = 0; i < n; i++)
            rx_put_locked(batch[i]);
        serial_rx_unlock(flags);

        if (n == 0u)
            return;

        /*
         * 3) 喂控制台行规程放在恢复中断之后: 回显要写串口, 没必要占着关中断;
         *    console_in_push 自己有临界区, 因此不会与中断里的另一次 push 交错。
         */
        for (uint32_t i = 0; i < n; i++)
            console_in_push((char)batch[i]);
    }
}

int serial_rx_getc(void)
{
    /* 自给自足: 先自己搬一次, 于是"只要硬件有数据就一定能取到",
     * 完全不依赖 IRQ 是否配好、也不依赖 tick 钩子是否挂上。 */
    serial_rx_poll();

    const uint64_t flags = serial_rx_lock();
    if (g_count == 0u) {
        serial_rx_unlock(flags);
        /* 宏本身已是负数: 必须写 BANIX_EAGAIN, 写成 -BANIX_EAGAIN 会变成 +3,
           调用方按 >= 0 判断就会把 +3 当成一个假字节. */
        return BANIX_EAGAIN;
    }
    const uint8_t b = g_ring[g_tail];
    g_tail = (g_tail + 1u) % SERIAL_RX_BUF_SIZE;
    g_count--;
    serial_rx_unlock(flags);

    return (int)b;
}

uint64_t serial_rx_dropped(void)
{
    return g_dropped;
}

int serial_rx_using_irq(void)
{
    return g_using_irq;
}

/*
 * tick 兜底: timer 只有一个钩子槽且已被 sched_init() 的 sched_tick 占用
 * (sched.c: timer_set_tick_hook(sched_tick))。所以本模块不抢那个槽, 而是由调用方
 * 把自己原本要装的钩子传进来, 我们串在它前面: 先搬运输入, 再交给 next ——
 * 谁的 tick 都不丢, 本文件也不需要认识调度器。
 */
static void serial_rx_tick_relay(uint64_t ticks)
{
    serial_rx_poll();

    void (*next)(uint64_t) = g_tick_next;
    if (next != NULL)
        next(ticks);
}

void serial_rx_attach_tick(void (*next)(uint64_t ticks))
{
    g_tick_next = next;
    timer_set_tick_hook(serial_rx_tick_relay);
}
