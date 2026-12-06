#ifndef BANIX_KERNEL_ISR_H
#define BANIX_KERNEL_ISR_H

#include <stdint.h>

/*
 * 中断/异常现场。
 *
 * 不变量: 本结构的字段顺序必须与 arch/x86_64/isr.S 中 isr_common 的压栈顺序
 * 严格对应 (内存从低到高)。改动任何一边都必须同步改另一边, 否则字段全部错位,
 * 异常定位会得到完全错误的 rip/cs。
 *
 * isr.S 的压栈顺序为:
 *     rax, rbx, rcx, rdx, rsi, rdi, rbp, r8, r9, r10, r11, r12, r13, r14, r15
 * 因此最后压入的 r15 位于最低地址, 即本结构第一个字段。
 *
 * 为什么不含 rsp/ss:
 *   阶段 0/1 全程运行在 ring 0。特权级不变时 CPU 的异常帧只有 RFLAGS/CS/RIP,
 *   并不压入 RSP/SS。若在此保留这两个字段, 读到的会是 rip 之下的栈垃圾, 反而
 *   误导调试。等阶段 2 支持 ring 3 时, 再以"仅当 (cs & 3) != 0 时有效"为前提扩展。
 */
struct regs {
    uint64_t r15, r14, r13, r12, r11, r10, r9, r8;
    uint64_t rbp, rdi, rsi, rdx, rcx, rbx, rax;
    uint64_t vector, error_code;   /* 由 isr.S 的桩压入 */
    uint64_t rip, cs, rflags;      /* 由 CPU 压入 */
};

/* isr.S 的公共入口调用此函数 (C 端处理) */
void isr_dispatch(struct regs *r);

/* 异常向量的人类可读名字, 如 "#PF"; 非 0-31 返回 NULL */
const char *isr_exception_name(uint64_t vector);

#endif /* BANIX_KERNEL_ISR_H */
