#ifndef BANIX_KERNEL_CONSOLE_H
#define BANIX_KERNEL_CONSOLE_H

#include <stddef.h>
#include <stdint.h>

#include <banix/error.h>      /* 输入接口用 BANIX_EAGAIN / BANIX_EINVAL (宏本身即负值, 不要再加负号) */

/*
 * 输出后端抽象。
 *
 * 阶段 0/1 只注册串口 sink; 阶段 2 引入 framebuffer 文本控制台时会再注册一个
 * sink, 届时 kprintf 无需任何改动。
 */
typedef struct console_sink {
    void (*write)(const char *s, size_t n);
} console_sink_t;

/* 复位 sink 列表并注册串口 sink (由 kmain 在最早阶段调用) */
void console_init(void);

/* 成功返回 0; sink 为空或列表已满返回 -1 */
int  console_register(const console_sink_t *sink);

/* 把一段字节广播给所有已注册 sink */
void console_write(const char *s, size_t n);

/*
 * ==================== 阶段 6: 控制台输入 (行规程) ====================
 * 实现在 src/kernel/console_in.c (console.c 只负责输出, 一行未改)。
 *
 * 数据流: serial_rx_poll() -> console_in_push(每个字节) -> 三条出口:
 *   1. 行规程: 退格/回显/整行, 完成后进入整行队列 -> console_in_poll_line()
 *   2. 原始字符环 (256 字节)                      -> console_in_getchar()
 *   3. 将来键盘等其它输入源也只需调用 console_in_push()
 *
 * 出口 1 与 2 是**两条独立的取数路径**, 同一个字节会同时进入两者: 使用方只能选
 * 一条 (shell 用 poll_line; fd 0 的 read 用 getchar), 不要混用。
 *
 * 行内容**不含行尾的 '\n'**; poll_line 把 buf 填成 NUL 结尾的字符串并返回长度
 * (空行返回 0)。
 *
 * 【返回值极性 —— 本文件曾是同一个错误的 5 个发生点之一, 别再来第 6 次】
 * BANIX_E* 宏**本身就是负数** (BANIX_EAGAIN == -3), 所以一律 `return BANIX_EAGAIN;`;
 * 写成 `-BANIX_EAGAIN` 得到的是 **+3**。fd.c 的 console 读路径按 `if (c >= 0)` 判断
 * "拿到了一个字符", 于是这个正数会被当成**一个凭空出现的 0x03 字节**: 没有输入时
 * read(0) 也会返回 1, O_NONBLOCK 与超时分支永远走不到, 交互式 shell 会拿到伪造字节。
 * =====================================================================
 */
#define CONSOLE_LINE_MAX   256u   /* 单行最大字符数 (含结尾 NUL 的位置) */
#define CONSOLE_LINE_QUEUE 4u     /* 整行队列深度 */
#define CONSOLE_RAW_SIZE   256u   /* 原始字符环大小 */

/* 复位所有输入状态 (行缓冲/整行队列/原始环/计数)。可重复调用。 */
void console_in_init(void);

/*
 * 投入一个字节 (中断上下文与外设输入源都可以调)。
 *   - '\r' 归一为 '\n';
 *   - 退格 0x08 / 0x7F: 行首处安全忽略, 否则回显 "\b \b";
 *   - 行缓冲满 / 整行队列满 / 原始环满: 安全丢弃并响铃, 绝不越界;
 *   - Ctrl-C (0x03) **不做**信号驱动的交互中断, 只作为一个普通字符记录。
 * 回显一律走 console_write (不加锁、不 kprintf)。
 */
void console_in_push(char c);

/*
 * 取一整行: 有完整行返回行长度 (不含 '\n'), 无返回 -BANIX_EAGAIN。
 * buf 放不下 (n < 行长 + 1) 时返回 -BANIX_EINVAL 并且**不消费**该行。
 * 内部先 serial_rx_poll() 一次, 因此不依赖中断/tick 钩子。
 */
int console_in_poll_line(char *buf, size_t n);

/* 取一个原始字符 (0..255); 无数据返回 -BANIX_EAGAIN。同样先自己 poll 一次。 */
int console_in_getchar(void);

/*
 * ==================== 行规程开关 (termios c_lflag 子集) ====================
 *
 * 【为什么要有】Linux 程序的 readline (_rl_prep_terminal) 会把终端切成 raw —— 清
 * ICANON/ECHO —— 然后**自己**回显。内核若无条件回显, 每个字符就有两份 (真机症状:
 * `print(4242)` 在 REPL 里出现两行); 而且 select 仍按"整行到齐"判定, Python 的
 * PyOS_Readline 会认为 fd0 不可读, 击键要等 10 s 预算耗尽才被处理。
 *
 * 【默认值】CONSOLE_LFLAG_ECHO (ICANON 关) —— 与引入本功能之前逐字节的行为**完全
 * 一致**, 所以原生 shell / .bex 程序一行都不用改。Linux 程序通过 TCSETS 自己切换。
 *
 * 【数值】与 Linux termios 的 ICANON/ECHO 同值, 但名字是本模块自己的: linux 层在
 * LINUX_* 与 CONSOLE_LFLAG_* 之间显式换算 (见 linux_syscall.c 的 ioctl 分支), 不靠
 * "数值碰巧相等"来省代码。
 */
#define CONSOLE_LFLAG_ICANON 0x0002u
#define CONSOLE_LFLAG_ECHO   0x0008u

/* 设置/读取行规程开关; 只保留上面两位, 其它位丢弃。 */
void     console_in_set_lflag(uint32_t lflag);
uint32_t console_in_lflag(void);

/* 原始字符环里待取的字节数 (非规范模式下 select/poll 的可读判定口径)。 */
uint32_t console_in_raw_pending(void);

/* 已排队等待取走的整行数 / 因队列满被丢弃的整行数 / 原始环丢字节数 (诊断用)。 */
uint32_t console_in_pending_lines(void);
uint32_t console_in_dropped_lines(void);
uint32_t console_in_dropped_chars(void);

#endif /* BANIX_KERNEL_CONSOLE_H */
