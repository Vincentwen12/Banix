#ifndef BANIX_KERNEL_SERIAL_H
#define BANIX_KERNEL_SERIAL_H

#include <stddef.h>
#include <stdint.h>

#include <banix/error.h>      /* 阶段 6: 接收接口用 BANIX_EAGAIN (负值宏本身) 表示"暂无数据" */
#include <kernel/console.h>

/* COM1 上的 16550 串口, 轮询发送 (阶段 0/1 不接收, 也不使用中断) */

void serial_init(void);
void serial_putc(char c);
void serial_write(const char *s, size_t n);

/* 作为 console sink 注册用 */
const console_sink_t *serial_console_sink(void);

/*
 * ========================== 阶段 6: COM1 接收 ==========================
 * 实现在 src/kernel/serial_rx.c (serial.c 只负责发送, 一行未改)。
 *
 * 结构: 单生产者 (IRQ4 中断 / 轮询) -> 256 字节环形缓冲 -> 单消费者 (读方)。
 *   满时**丢弃新到的字节并计数**, 绝不覆盖尚未读走的数据。
 *
 * 两条路径都要能用:
 *   - 中断优先: serial_rx_init() 注册 IRQ4 (经 acpi_isa_irq_to_gsi(4) 折算 GSI),
 *     成功则使能 UART 的"收到数据"中断;
 *   - 轮询兜底: 注册失败只打印一行并退化为轮询, **绝不 panic**。
 *     而且 serial_rx_getc() 每次都会先自己 poll 一次 —— 因此即使中断和 tick 钩子
 *     都没有, 只要读方来读就能拿到数据, 不依赖任何周期性上下文。
 *
 * 需要"每 tick 自动搬一次"时用 serial_rx_attach_tick(next): 它会把自己串在
 * 你传入的 tick 钩子(next, 例如 sched_tick)之前 —— 因为 timer 只有一个钩子槽,
 * 且已被 sched_init() 的 sched_tick 占用, 所以本模块**不**自动抢那个槽。
 *
 * 【返回值极性 —— 本文件曾是同一个错误的 5 个发生点之一, 别再来第 6 次】
 * BANIX_E* 宏**本身就是负数** (BANIX_EAGAIN == -3), 所以一律 `return BANIX_EAGAIN;`;
 * 写成 `-BANIX_EAGAIN` 得到的是 **+3**。而 fd.c 的 console 读路径按 `if (c >= 0)`
 * 判断"拿到了一个字符", 于是这个正数会被当成**一个凭空出现的 0x03 字节** —— 表现是
 * "没有输入也 read(0) 返回 1", O_NONBLOCK 与超时分支根本走不到。serial_rx_getc()
 * 同样会被 `>= 0` 的调用方当成假字节。
 * ======================================================================
 */
#define SERIAL_RX_BUF_SIZE 256u

/* 初始化接收: 4) 复位环形缓冲; 2) 尝试注册 IRQ4; 3) 成功则使能 RX 中断。
 * 必须在 irq_init() 之后调用 (irq_register 的前置条件)。可重复调用。 */
void serial_rx_init(void);

/* 把 16550 FIFO 里当前所有字节搬进环形缓冲 (并喂给控制台行规程 console_in_push)。
 * 只做端口 I/O 与内存操作: 不加锁、不打印, 因此**中断上下文里可以安全调用**
 * (IRQ4 处理函数与 tick 钩子调用的就是它)。 */
void serial_rx_poll(void);

/* 取一个字节: 返回 0..255; 无数据返回 -BANIX_EAGAIN。
 * 内部先 serial_rx_poll() 一次, 所以不依赖中断是否配好。 */
int serial_rx_getc(void);

/* 因环形缓冲满而丢弃的字节数 (诊断用, 只增不减)。 */
uint64_t serial_rx_dropped(void);

/* 1 = IRQ4 已注册 (中断模式); 0 = 退化为轮询。 */
int serial_rx_using_irq(void);

/*
 * 可选: 把本模块接进"每 tick 一次"的兜底路径。
 * next 传调用方**自己原本要装的那个 tick 钩子** (当前树上是 sched_tick):
 * 每个 tick 先 serial_rx_poll(), 再调用 next(ticks) —— 谁的 tick 都不丢,
 * 本文件也不需要认识调度器。必须在 timer_init() 之后、且在你确认 next 就是
 * 当前钩子时调用一次 (建议紧挨 sched_init() 之后)。传 NULL 表示只做搬运。
 */
void serial_rx_attach_tick(void (*next)(uint64_t ticks));

#endif /* BANIX_KERNEL_SERIAL_H */
