/*
 * Banix — 控制台输入 (阶段 6)
 *
 * 行规程 + 原始字符两条出口, 供阶段 6 的 shell (fd 0) 使用。console.c 只管输出,
 * 一行未改; 输入源只有一个入口 console_in_push(), 由 serial_rx 调用, 将来的键盘
 * 驱动也接在同一个入口上。
 *
 *   serial_rx_poll() --(每个字节)--> console_in_push(c)
 *                                        |
 *                    +-------------------+--------------------+
 *                    |                                        |
 *              行规程 (退格/回显/整行)                  原始字符环 256B
 *                    |                                        |
 *           整行队列 4x256 -> console_in_poll_line()   -> console_in_getchar()
 *
 * 行编辑:
 *   - '\r' 归一为 '\n' (终端回车的两种编码, 上层只见一种);
 *   - 退格 0x08 / 0x7F: 规范模式 (ICANON) 下行首处安全忽略, 否则从行缓冲里删一个
 *     字符并回显 "\b \b";
 *   - 行缓冲满 / 整行队列满 / 原始环满: 安全丢弃 + 响铃, 绝不越界;
 *   - Ctrl-C 只当作一个普通字符记录 (阶段 6 明确不做信号驱动的交互打断);
 *   - **回显受 termios ECHO 位控制** (console_in_set_lflag): readline 把终端切到
 *     raw 后自己回显, 内核必须闭嘴, 否则每个字符两份 (真机症状见 console.h);
 *   - 回显一律 console_write (它不加锁、不 kprintf, 中断上下文里也能用)。
 *
 * 互斥: push 可能来自中断 (IRQ4) 也可能来自线程里的轮询, 两者会互相打断, 所以
 * 所有状态更新都在 cli/sti 临界区里完成 —— 与 serial_rx.c 同一理由 (中断上下文
 * 不能取自旋锁)。回显被挪到临界区之外, 关中断的时间只有内存操作。
 */

#include <kernel/console.h>
#include <kernel/io.h>            /* intr_save / intr_restore */
#include <kernel/serial.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define LINE_MAX  CONSOLE_LINE_MAX
#define QUEUE_MAX CONSOLE_LINE_QUEUE
#define RAW_MAX   CONSOLE_RAW_SIZE

#define CH_BELL   '\a'
#define CH_BS     '\b'
#define CH_DEL    0x7Fu
#define CH_CR     '\r'
#define CH_LF     '\n'

/* 行缓冲: 当前正在编辑的这一行 (不含行尾 '\n') */
static char     g_line[LINE_MAX];
static uint32_t g_line_len;

/* 整行队列: 已完成、等待 console_in_poll_line() 取走的行 */
static char     g_lines[QUEUE_MAX][LINE_MAX];
static uint32_t g_q_len[QUEUE_MAX];
static uint32_t g_q_head;
static uint32_t g_q_tail;
static uint32_t g_q_count;
static uint32_t g_lines_dropped;

/* 原始字符环: console_in_getchar() 的出口 */
static uint8_t  g_raw[RAW_MAX];
static uint32_t g_raw_head;
static uint32_t g_raw_tail;
static uint32_t g_raw_count;
static uint32_t g_raw_dropped;

/*
 * 行规程开关 (termios c_lflag 子集)。默认 ECHO 开、ICANON 关 —— 与引入这个状态
 * 之前的行为逐字节一致 (原生 shell/.bex 是"逐字节读 + 内核回显")。Linux 程序用
 * TCSETS 切换, 见 include/kernel/console.h 的说明。
 */
static uint32_t g_lflag = CONSOLE_LFLAG_ECHO;

/* 临界区 (weak: 只为宿主机单元测试替换为空操作; 内核里就是 cli/sti) */
uint64_t console_in_lock(void);
void     console_in_unlock(uint64_t flags);

__attribute__((weak)) uint64_t console_in_lock(void)
{
    return intr_save();
}

__attribute__((weak)) void console_in_unlock(uint64_t flags)
{
    intr_restore(flags);
}

void console_in_init(void)
{
    const uint64_t flags = console_in_lock();

    g_line_len = 0;

    g_q_head = 0;
    g_q_tail = 0;
    g_q_count = 0;
    g_lines_dropped = 0;

    g_raw_head = 0;
    g_raw_tail = 0;
    g_raw_count = 0;
    g_raw_dropped = 0;

    g_lflag = CONSOLE_LFLAG_ECHO;   /* 回默认值: 原生 shell/bex 的逐字节语义 */

    console_in_unlock(flags);
}

void console_in_push(char c)
{
    char     echo[8];                 /* 最多 3 (退格) + 1 (响铃) */
    uint32_t en = 0;
    bool     bell = false;

    if (c == CH_CR)
        c = CH_LF;                    /* 回车归一: 上层永远只看到 '\n' */

    const uint64_t flags = console_in_lock();

    const bool canon   = (g_lflag & CONSOLE_LFLAG_ICANON) != 0u;
    const bool echo_on = (g_lflag & CONSOLE_LFLAG_ECHO) != 0u;

    /* ---- (1) 原始字符环: 给 console_in_getchar() ---- */
    if (g_raw_count < RAW_MAX) {
        g_raw[g_raw_head] = (uint8_t)c;
        g_raw_head = (g_raw_head + 1u) % RAW_MAX;
        g_raw_count++;
    } else {
        g_raw_dropped++;
        bell = true;
    }

    /* ---- (2) 行规程: 给 console_in_poll_line() ---- */
    if (c == CH_LF) {
        if (g_q_count < QUEUE_MAX) {
            for (uint32_t i = 0; i < g_line_len; i++)
                g_lines[g_q_head][i] = g_line[i];
            g_q_len[g_q_head] = g_line_len;
            g_q_head = (g_q_head + 1u) % QUEUE_MAX;
            g_q_count++;
        } else {
            g_lines_dropped++;         /* 队列满: 丢掉这一整行并响铃 */
            bell = true;
        }
        g_line_len = 0;
        if (echo_on)
            echo[en++] = CH_LF;        /* serial_putc 会把 '\n' 展开成 "\r\n" */
    } else if (canon && (c == CH_BS || c == CH_DEL)) {
        /*
         * 退格只有规范模式才由内核处理: 非规范模式 (raw) 下这个字节属于用户程序
         * (readline 自己会发 "\b \b"), 内核再删一遍就会双删、内容错位。
         */
        if (g_line_len > 0u) {
            g_line_len--;
            if (echo_on) {
                echo[en++] = CH_BS;
                echo[en++] = ' ';
                echo[en++] = CH_BS;
            }
        }
        /* 行首退格: 安全忽略 (不响铃、不越界) */
    } else {
        /* 普通字符 (含 Ctrl-C 0x03: 只作为一个字符记录, 不做信号驱动) */
        if (g_line_len + 1u < LINE_MAX) {
            g_line[g_line_len++] = c;
            if (echo_on)
                echo[en++] = c;
        } else {
            bell = true;               /* 行满: 丢弃这个字符并响铃 */
        }
    }

    if (bell && echo_on)
        echo[en++] = CH_BELL;

    console_in_unlock(flags);

    /*
     * 回显放在临界区之外: console_write 会做端口 I/O, 没必要占着关中断,
     * 也避免"在临界区里调用输出路径"这种以后容易变成自锁的写法。
     */
    if (en > 0u)
        console_write(echo, en);
}

int console_in_poll_line(char *buf, size_t n)
{
    /* 自给自足: 不依赖中断/tick 钩子, 读之前先自己搬一次硬件 FIFO */
    serial_rx_poll();

    if (buf == NULL)
        /* 宏本身已是负数: 必须写 BANIX_EINVAL, 写成 -BANIX_EINVAL 会变成 +5. */
        return BANIX_EINVAL;

    const uint64_t flags = console_in_lock();

    if (g_q_count == 0u) {
        console_in_unlock(flags);
        /* 宏本身已是负数: 必须写 BANIX_EAGAIN. */
        return BANIX_EAGAIN;                  /* 暂无完整行 */
    }

    const uint32_t len = g_q_len[g_q_tail];
    if ((size_t)len + 1u > n) {
        console_in_unlock(flags);
        /* 宏本身已是负数: 必须写 BANIX_EINVAL. */
        return BANIX_EINVAL;                  /* 放不下: **不消费**, 让调用方换大缓冲 */
    }

    for (uint32_t i = 0; i < len; i++)
        buf[i] = g_lines[g_q_tail][i];
    buf[len] = '\0';

    g_q_tail = (g_q_tail + 1u) % QUEUE_MAX;
    g_q_count--;

    console_in_unlock(flags);
    return (int)len;
}

int console_in_getchar(void)
{
    serial_rx_poll();

    const uint64_t flags = console_in_lock();

    if (g_raw_count == 0u) {
        console_in_unlock(flags);
        /* 宏本身已是负数: 必须写 BANIX_EAGAIN. */
        return BANIX_EAGAIN;
    }

    const int c = (int)(uint8_t)g_raw[g_raw_tail];
    g_raw_tail = (g_raw_tail + 1u) % RAW_MAX;
    g_raw_count--;

    console_in_unlock(flags);
    return c;
}

uint32_t console_in_pending_lines(void)
{
    return g_q_count;
}

uint32_t console_in_dropped_lines(void)
{
    return g_lines_dropped;
}

uint32_t console_in_dropped_chars(void)
{
    return g_raw_dropped;
}

uint32_t console_in_raw_pending(void)
{
    const uint64_t flags = console_in_lock();
    const uint32_t n = g_raw_count;
    console_in_unlock(flags);
    return n;
}

void console_in_set_lflag(uint32_t lflag)
{
    const uint64_t flags = console_in_lock();
    g_lflag = lflag & (CONSOLE_LFLAG_ICANON | CONSOLE_LFLAG_ECHO);
    console_in_unlock(flags);
}

uint32_t console_in_lflag(void)
{
    const uint64_t flags = console_in_lock();
    const uint32_t lflag = g_lflag;
    console_in_unlock(flags);
    return lflag;
}
