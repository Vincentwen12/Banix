#ifndef BANIX_KERNEL_PANIC_H
#define BANIX_KERNEL_PANIC_H

#include <stdint.h>

struct regs;

/*
 * 设置异常现场, 供 panic 打印真实的 rip/cs/rflags。
 * 传 NULL 恢复为"读取当前 CPU 状态"。由 isr_dispatch 在调用 panic 前设置。
 */
void panic_set_frame(const struct regs *r);

/*
 * 输出格式契约 (异常定位全靠它, 不要随意改动):
 *
 *     panic: <msg> at <file>:<line>
 *     rip=0x0000000000000000 cs=0x0008 rflags=0x0000000000000002
 *
 * 阶段 2 起, 这两行之后会**追加**一份崩溃转储 (include/kernel/crashdump.h):
 * 15 个通用寄存器、现场读的 rsp/rbp、CR0/2/3/4/EFER、RBP 链回溯、内存状态。
 * 追加部分不改上面两行的形状; panic_at 依然是 noreturn, 签名与属性不变。
 *
 * panic 路径上只允许 kvprintf (无锁、栈缓冲、可重入); 绝不能改成会取
 * irqsave 自旋锁的 kprintf —— 否则在"锁的持有者已死"的场景下会永久自旋。
 */
void panic_at(const char *file, int line, const char *fmt, ...)
    __attribute__((format(printf, 3, 4), noreturn));

#define panic(...) panic_at(__FILE__, __LINE__, __VA_ARGS__)

#endif /* BANIX_KERNEL_PANIC_H */
