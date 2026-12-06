/* Banix — 进入 ring 3 的蹦床 (x86_64, 阶段 4)
 *
 * void user_enter(uint64_t entry (rdi), uint64_t stack_top (rsi))  —— 不返回。
 *
 * 调用时机: sched.c 的 kthread_start() 在 me->vspace != NULL 时调用它, 也就是
 * "这是一个用户线程"的时刻。此时仍在**内核栈**上, 处于正常的 C 调用状态
 * (RSP 按 SysV ABI 对齐), 所以这里只需要:
 *   1. 把 CPU iretq 需要的五元组压到当前(内核)栈上;
 *   2. 清掉通用寄存器, 不把内核里的残留数据泄露给用户态;
 *   3. iretq —— CPU 借此切换到 ring 3 (装载 CS/SS 的 RPL3, 换到用户栈, 恢复 IF)。
 *
 * 压栈顺序必须是 SS, RSP, RFLAGS, CS, RIP (自低向高被 iretq 依次弹出):
 *   iretq 从栈顶开始弹 RIP, CS, RFLAGS, RSP, SS —— 所以最后压的必须是 RIP。
 *   ring 3 是特权级下降, 所以 RSP 与 SS **必须**出现在帧里 (同级 iretq 不弹它们)。
 *
 * 选择子取值 (见 include/kernel/gdt.h):
 *   0x4b = GDT_USER_DATA_SELECTOR = 0x48 | RPL3   (槽 9, 64 位数据段 DPL=3)
 *   0x53 = GDT_USER_CODE_SELECTOR = 0x50 | RPL3   (槽 10, 64 位代码段 DPL=3)
 * 这里的立即数是硬编码 (汇编不能 include C 头); 自测里有 objdump 断言核对这两个
 * 值, 改 gdt.h 时必须同步改这里。
 * CS/SS 必须带 RPL3: 带 RPL0 的 iretq 到 DPL=3 的段会被拒绝, 反过来 (RPL3 装
 * DPL0 的段) 立刻 #GP —— 两种都会让第一次 user_enter 就崩。
 *
 * RFLAGS 里 IF=1 (用户态要有中断), bit1 是保留位恒为 1, 其余全 0:
 * 尤其 DF=0, 用户代码可以放心用字符串指令。
 */

.section .text

.global user_enter
.type user_enter, @function
user_enter:
    movq %rdi, %rax         /* 先留一份入口地址; 下面要清 rdi */

    pushq $0x4b             /* SS     = 用户数据段 (RPL3) */
    pushq %rsi              /* RSP    = 用户栈顶 (高地址) */
    pushq $0x202            /* RFLAGS = IF=1 | 保留位1 */
    pushq $0x53             /* CS     = 用户代码段 (RPL3) */
    pushq %rax              /* RIP    = 用户入口 */

    /*
     * 清通用寄存器防泄密。**必须在压栈之后**: 上面用到了 %rax(入口) 与 %rsi(栈顶),
     * 而且 iretq 的帧已经在栈上了, 清寄存器不会再动它。
     * 刻意**不清 %rsp**: 它就是 iretq 要用的栈指针; iretq 一执行, RSP 就被换成
     * 用户栈顶 (%rsi 的那份拷贝已经在帧里了)。
     * 也不清 %rbp: 见下行 —— 它也在清理列表里, 但放在最后 (清完就 iretq, 不再用栈)。
     */
    xorl %eax, %eax
    xorl %ebx, %ebx
    xorl %ecx, %ecx
    xorl %edx, %edx
    xorl %esi, %esi
    xorl %edi, %edi
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    xorl %r10d, %r10d
    xorl %r11d, %r11d
    xorl %r12d, %r12d
    xorl %r13d, %r13d
    xorl %r14d, %r14d
    xorl %r15d, %r15d
    xorl %ebp, %ebp

    iretq                   /* 到这里已经不可能回到内核: 内核线程上下文就此结束 */
.size user_enter, . - user_enter

/* =====================================================================
 * void user_enter_frame(const struct regs *r (rdi))  —— 不返回 (阶段 7)
 *
 * 与 user_enter 并列, **不改 user_enter 一个字节**。差别只有一处, 但那一处就是它的
 * 全部意义: 本函数按 r 里的字段**原样恢复** 15 个通用寄存器, **不清零** —— 因为
 * fork 的子进程要在父进程"被 int $0x80 中断"的同一处继续执行 (调用方把帧里的 rax
 * 改成 0, 于是子进程从 fork() 返回 0), 清寄存器就把父进程的现场抹掉了。
 *
 * 帧布局 (与 include/kernel/isr.h 的 struct regs 字段顺序一致, 偏移以字节计):
 *      0 r15,   8 r14,  16 r13,  24 r12,  32 r11,  40 r10,  48 r9,   56 r8,
 *     64 rbp,  72 rdi,  80 rsi,  88 rdx,  96 rcx, 104 rbx, 112 rax,
 *    120 vector, 128 error_code, 136 rip, 144 cs, 152 rflags,
 *    160 用户 RSP, 168 用户 SS      <-- 这两个**不在** struct regs 里
 *
 * 160/168 从哪来: 这份帧来自 ring 3 的 `int $0x80`, CPU 在 RIP/CS/RFLAGS 之后还压了
 * RSP/SS; 而 struct regs 刻意在 rflags 结束 (见 isr.h 顶部注释: 那两项"仅当
 * (cs & 3) != 0 时有效")。所以那两个 qword 就紧跟结构体之后 —— fork 的两侧
 * (kthread_create_user_forked 拷 176 字节、本函数读 160/168) 靠这条约定对齐,
 * **不需要改 isr.h**。
 *
 * 恢复顺序 (为什么这么排):
 *   1. 先把 iretq 需要的五元组压到当前内核栈 (SS, RSP, RFLAGS, CS, RIP; 最后压 RIP);
 *   2. 再逐个恢复通用寄存器 —— 这一步用 %r11 当帧指针, 所以 **%r11 必须最后恢复**;
 *   3. iretq (CPU 借此切回 ring 3, 从帧里装载用户 RSP/SS)。
 * 不能先恢复寄存器再压帧 (压帧还要寄存器当临时存放), 也不能靠 %rsp 去寻址帧
 * (帧在内核栈的另一个位置, 不是当前栈顶)。
 *
 * 契约: 调用方 (fork_entry.S 的 fork_child_entry) 保证 r 指向合法帧、且 cs 低两位是 3。
 * 下面那条 testb 只是把"调用方违约"变成确定的 ud2 现场, 而不是拿一个 ring 0 帧去
 * iretq (那会静默跳到垃圾地址)。本函数**不要求**调用点 16 字节对齐: 它只有 pushq +
 * iretq, 没有 SSE、没有 C 局部对象。
 * ===================================================================== */
.global user_enter_frame
.type user_enter_frame, @function
user_enter_frame:
    movq %rdi, %r11                 /* r11 = 帧指针 (它自己最后才从帧里恢复) */
    testb $3, 144(%r11)             /* CS 低两位必须 = 3 (来自 ring 3) */
    jz .Lframe_bad

    movq 168(%r11), %rax            /* SS */
    pushq %rax
    movq 160(%r11), %rax            /* 用户 RSP */
    pushq %rax
    movq 152(%r11), %rax            /* RFLAGS (原样, 含 IF) */
    pushq %rax
    movq 144(%r11), %rax            /* CS */
    pushq %rax
    movq 136(%r11), %rax            /* RIP */
    pushq %rax

    /* 原样恢复 15 个通用寄存器; %r11 最后 —— 前面每一条都要用它寻址 */
    movq 0(%r11), %r15
    movq 8(%r11), %r14
    movq 16(%r11), %r13
    movq 24(%r11), %r12
    movq 40(%r11), %r10
    movq 48(%r11), %r9
    movq 56(%r11), %r8
    movq 64(%r11), %rbp
    movq 72(%r11), %rdi
    movq 80(%r11), %rsi
    movq 88(%r11), %rdx
    movq 96(%r11), %rcx
    movq 104(%r11), %rbx
    movq 112(%r11), %rax
    movq 32(%r11), %r11             /* 最后恢复帧指针自身 */

    iretq                           /* 回到用户态: RIP/CS/RFLAGS 与 RSP/SS 全部来自帧 */

.Lframe_bad:
    ud2                             /* 调用方违约: 这不是一个 ring 3 帧 */
.size user_enter_frame, . - user_enter_frame

/* 声明不需要可执行栈, 避免 ld 产生 RWX 段 */
.section .note.GNU-stack, "", @progbits
