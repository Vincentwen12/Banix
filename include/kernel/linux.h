#ifndef BANIX_KERNEL_LINUX_H
#define BANIX_KERNEL_LINUX_H

#include <banix/linux.h>

#include <stddef.h>
#include <stdint.h>

/*
 * ============================ Linux ABI 内核侧 (L0) ============================
 *
 * 入口: src/kernel/arch/x86_64/syscall_entry.S  (syscall/sysretq)
 * 分发: src/kernel/linux/linux_syscall.c        (MSR 初始化 + 裸号位分发)
 *
 * ---------------------------- 用户寄存器快照布局 (与 .S 逐字节一致) ----------------------------
 * `syscall` 指令的副作用: RIP -> RCX, RFLAGS -> R11, 且 **不切 RSP** (docs/linux-abi.md §2.3
 * 的 ★)。入口第一件事就是把 16 个用户寄存器快照到下面这个结构里 (布局见 §2.2), 于是
 * 返回值写回 `rax` 槽、信号层要的"返回点 rax"也在这里 —— 全程**不用 %rbx 暂存返回码**
 * (glibc 把函数指针放 rbx 跨 syscall, 覆盖它会 #PF, 见 §2.3 第 1 条)。
 */
struct linux_user_regs {
    uint64_t rax;      /*   0  (返回值写这里) */
    uint64_t rdi;      /*   8  */
    uint64_t rsi;      /*  16  */
    uint64_t rdx;      /*  24  */
    uint64_t r10;      /*  32  */
    uint64_t r8;       /*  40  */
    uint64_t r9;       /*  48  */
    uint64_t rflags;   /*  56  (来自 R11) */
    uint64_t rip;      /*  64  (来自 RCX) */
    uint64_t rbx;      /*  72  */
    uint64_t rbp;      /*  80  */
    uint64_t r12;      /*  88  */
    uint64_t r13;      /*  96  */
    uint64_t r14;      /* 104  */
    uint64_t r15;      /* 112  */
    uint64_t rsp;      /* 120  (用户栈, 入口自己存的) */
};

/* 让"结构体视图"和汇编写死的偏移在编译期对齐 (改一边不改另一边会立刻编译失败)。 */
_Static_assert(offsetof(struct linux_user_regs, rax) == 0,   "linux_user_regs 布局漂移");
_Static_assert(offsetof(struct linux_user_regs, r10) == 32,  "linux_user_regs 布局漂移");
_Static_assert(offsetof(struct linux_user_regs, r9) == 48,   "linux_user_regs 布局漂移");
_Static_assert(offsetof(struct linux_user_regs, rflags) == 56, "linux_user_regs 布局漂移");
_Static_assert(offsetof(struct linux_user_regs, rip) == 64,  "linux_user_regs 布局漂移");
_Static_assert(offsetof(struct linux_user_regs, rsp) == 120, "linux_user_regs 布局漂移");
_Static_assert(sizeof(struct linux_user_regs) == 128,        "linux_user_regs 必须是 16 x 8 字节");

/*
 * 初始化: 开 SCE (EFER |= 0x1)、写 STAR/LSTAR/FMASK。
 * **必须由 kmain 调用一次** (像 proc_init 那样)。不调用的话 LSTAR 是 0 ⇒ 用户态第一条
 * `syscall` 直接跳到 0 地址取指 ⇒ 内核态 #PF ⇒ panic。所以初始化是硬前提。
 *
 * 【STAR 不能照抄 docs/linux-abi.md 的 0x10】手册里那份 STAR = (0x10<<48)|(0x08<<32) 是
 * **标准 Linux GDT** 的布局 (用户段在 0x20/0x28)。Banix 的 GDT 不是那样: 用户数据段 =
 * 槽 9 = 0x48, 用户代码段 = 槽 10 = 0x50, 进用户态用的是 0x4b/0x53 (见 gdt.h 与
 * user_entry.S)。而 sysretq 要求:
 *     CS = STAR[63:48] + 16   (硬件再并上 RPL3)
 *     SS = STAR[63:48] + 8
 * ⇒ 要落到 Banix 的 0x50/0x48, 必须 STAR[63:48] = 0x40, 于是 CS=(0x40+16)|3 = 0x53、
 *   SS=(0x40+8)|3 = 0x4b —— 正好是 gdt.h 里那两个选择子。故:
 *     STAR = (0x40 << 48) | (0x08 << 32)     (syscall 侧 CS=0x08, SS=0x10 与 GDT 一致)
 * 照抄手册的 0x10 会让 sysretq 去装 0x23/0x1B (不存在的描述符) ⇒ #GP, 而且症状是
 * "syscall 进去、回不来", 极难定位。
 */
void linux_syscall_init(void);

/*
 * 裸 Linux 号位分发 (由 syscall_entry.S 调用)。
 *   nr = 用户 rax; a0..a5 = rdi, rsi, rdx, r10, r8, r9 (Linux 约定, 与原生 dispatch 的前
 *   6 个参数寄存器**恰好相同**, 所以入口不需要重排参数)。
 * 返回 Linux 语义的值: 成功为非负, 失败为 **-(int)LINUX_E***。
 * **未实现的号位返回 -LINUX_ENOSYS (-38), 绝不 panic** —— 用户程序的错不该打死内核。
 */
long linux_syscall_dispatch(uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
                           uint64_t a3, uint64_t a4, uint64_t a5);

#endif /* BANIX_KERNEL_LINUX_H */
