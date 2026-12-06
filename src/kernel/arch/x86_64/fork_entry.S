/* Banix — fork 子线程的入口蹦床 (x86_64, 阶段 7)
 *
 * void fork_child_entry(void)  —— 不返回。
 * 导出符号: sched.c 的 kthread_create_user_forked() 会把**伪造帧**的 retaddr 设成它。
 *
 * 【为什么需要它】fork 的子进程不是在"程序入口"开始跑, 而是在父进程被 `int $0x80`
 * 中断的那一条指令处"从 fork() 返回"。要做到这一点, 子线程第一次被调度时必须拿一份
 * **完整寄存器现场**去 iretq —— 那件事是 user_enter_frame() 干的; 本蹦床只负责把
 * 那份现场的地址从调度器约定好的寄存器里取出来交给它。
 *
 * =====================================================================================
 * 【约定原文 —— 与 sched.c / include/kernel/sched.h 必须逐字一致】(sync-core 定稿)
 *
 *   fork 子线程的内核栈布局 (sched.c 与 fork_entry.S 必须逐字一致)
 *     stack_top  = align_down_16(stack_base + stack_size)     -- 16 对齐
 *     regs_va    = stack_top - 176            -- 176 = 11*16, 所以 regs_va 也是 16 对齐
 *                  [regs_va +   0, regs_va + 160) = struct regs 副本 (rax = 0, 其余照抄父的)
 *                  [regs_va + 160)               = 用户 RSP  (CPU 在 ring3 中断时压的)
 *                  [regs_va + 168)               = 用户 SS
 *     frame_base = regs_va - 72               -- 8 个 qword: r15,r14,r13,r12,rbx,rbp,rflags,retaddr
 *                  slot[4] (rbx) = regs_va
 *                  slot[6]       = 0x202 (IF=1)
 *                  slot[7]       = fork_child_entry
 *     t->rsp     = frame_base
 *     ⇒ 进入 fork_child_entry 时: RSP = regs_va - 8 (≡ 8 mod 16), RBX = regs_va
 *   要点: 进入蹦床时 **RSP 必须在那份 176 字节帧的下方**(这里正好低 8 字节)。
 *         蹦床的 call/后续压栈只会往下走, 绝不会碰到帧; 它也不需要知道 RSP 的具体值。
 * =====================================================================================
 *
 * 【为什么 rbx 是数据通道】context_switch (src/kernel/sched/switch.S) 会从伪造帧里
 * `popq %r15, %r14, %r13, %r12, %rbx, %rbp`, 再 `popfq`, 再 `ret`。所以伪造帧的
 * slot[4] 恰好被装进 %rbx 带到本函数入口 —— 用它传"帧地址"就不必在汇编里去读栈偏移
 * (栈偏移是那种"改一个字就静默错位"的东西, 我们不在这里重新发明一遍)。
 *
 * 【为什么不用核对 16 字节对齐】user_enter_frame 是纯汇编 (只有 pushq + iretq, 没有
 * SSE、没有 C 局部对象), 所以调用点 RSP ≡ 8 或 ≡ 0 (mod 16) 都无所谓 —— 这一点与
 * kthread_entry_trampoline 不同 (那个要 `call kthread_start` 这个 C 函数, 才有对齐自糾正)。
 * 若将来在这里加 C 辅助函数, 必须改成 `jmp` 并保证 SysV 入口对齐 (RSP ≡ 8 mod 16)。
 *
 * 【不返回】user_enter_frame 是 noreturn; 万一它返回 (契约被破坏), 立即 `ud2` 把问题
 * 变成确定的现场, 而不是继续跑在一块已经被弹空的栈上 —— 与 switch.S 的
 * kthread_entry_trampoline 同一处理方式。
 */

.section .text

.global fork_child_entry
.type fork_child_entry, @function
fork_child_entry:
    cld                     /* 明确 DF=0: 后面进的是用户态代码, 依赖方向标志为 0 */

#ifdef TRAMP_TRACE
    /*
     * ---- 诊断标记 (编译开关 TRAMP_TRACE, **默认关闭**) ----
     * 打印一行: `[tramp] regs=0x<16 hex> rip=0x<16 hex>` + '\n'
     *   regs = %rbx = 那份 176 字节帧的地址 (regs_va)。**每个孩子一个不同的值**
     *          (各自的内核栈不同), 所以它是"哪个孩子进了蹦床"的唯一标识, 而且是白送的
     *          —— 值本来就在 %rbx 里。
     *          为什么需要它: 那一刻两个孩子的**用户 RIP 是同一个值** (都停在
     *          `int $0x80` 的返回处), 所以单看 rip= 只能证明"蹦床进过", 证明不了
     *          "进了几个"; 而"进了一次还是两次"正好区分"停在 iretq/用户态之后"与
     *          "停在别处 (exec 内部)"。
     *   rip  = 帧里的**用户 RIP** (struct regs 偏移 136)。
     *
     * 为什么用**裸 COM1 输出**而不是 kprintf / irq_diag:
     *   这个标记存在的场合正是"用户态入口出不去"那种内核半死状态, 所以它必须
     *   (1) 不取锁、(2) 不用栈、(3) 不依赖内核 C 代码健康。kprintf 会取锁 (违反 ISR
     *   安全纪律, 见 pf.c); irq_diag -> kvprintf 确实无锁可重入 (idt.c:234), 但它仍是
     *   一次 C 调用 + 一整套格式化; 裸 outb 零依赖 —— 在被怀疑的那条路径上, 越少依赖越好。
     *
     * 为什么它**不改变行为** (不只是"我检查过", 有两条结构性理由):
     *   1. 只碰 %rax/%rdx/%rcx/%r8/%rsi —— 全是 caller-saved scratch; 本蹦床自己只需要
     *      %rbx (帧地址), 而下面这段**一个字节都不碰 %rbx**; 用户可见的 15 个通用寄存器
     *      由 user_enter_frame **从帧里**恢复, 与这些 scratch 值无关;
     *   2. **帧在 RSP 之上** (约定: 入口 RSP = regs_va-8) ⇒ 这里的 push/call 只会往 RSP
     *      下方走, **不可能踩到那份 176 字节帧** —— 这是那条栈约定顺带买到的性质,
     *      也正是"为什么在蹦床里调辅助代码是安全的"的实质理由。
     *   push/pop 与 call/ret 全部成对, 退出这段时 RSP 与进来时一致。
     */
    leaq .Ltramp_prefix(%rip), %rsi
    call .Ltramp_puts
    movq %rbx, %rax                 /* regs_va: 每个孩子唯一 (在任何 call 之前先取) */
    call .Ltramp_puthex64
    leaq .Ltramp_mid(%rip), %rsi
    call .Ltramp_puts
    movq 136(%rbx), %rax            /* 用户 RIP: struct regs 偏移 136 */
    call .Ltramp_puthex64
    movb $0x0a, %al                 /* '\n' */
    call .Ltramp_putc
#endif

    movq %rbx, %rdi         /* 约定: %rbx = regs_va (那份 struct regs + RSP/SS 的地址) */
    call user_enter_frame   /* noreturn: 按帧恢复 15 个通用寄存器 + RIP/CS/RFLAGS/RSP/SS */
    ud2
.size fork_child_entry, . - fork_child_entry

#ifdef TRAMP_TRACE
/*
 * 诊断用的最小 COM1 输出 (仅 TRAMP_TRACE 下编译)。全部只碰 caller-saved scratch,
 * 绝不碰 %rbx。轮询 LSR 的 THR-empty 位 (bit5) 再写数据口: 端口不存在时 inb 读回
 * 0xff, bit5 仍为 1, 所以一定前进, 不会忙等挂死。
 */
.Ltramp_putc:                           /* 入: %al = 字符; 破坏 %rdx */
    pushq %rax
    movw $0x03fd, %dx                   /* COM1 LSR */
101:
    inb %dx, %al
    testb $0x20, %al                    /* bit5 = THR empty */
    jz 101b
    movw $0x03f8, %dx                   /* COM1 数据口 */
    popq %rax
    outb %al, %dx
    ret

.Ltramp_puts:                           /* 入: %rsi = NUL 结尾串; 破坏 %rax/%rsi */
102:
    movb (%rsi), %al
    testb %al, %al
    jz 103f
    incq %rsi
    call .Ltramp_putc
    jmp 102b
103:
    ret

.Ltramp_puthex64:                       /* 入: %rax = 值; 破坏 %rax/%rcx/%r8 */
    movq %rax, %rcx
    movl $16, %r8d                      /* 16 个 nibble */
104:
    movq %rcx, %rax
    shrq $60, %rax
    andl $0x0f, %eax
    cmpl $10, %eax
    jb 105f
    addl $0x57, %eax                    /* 'a' - 10 */
    jmp 106f
105:
    addl $0x30, %eax                    /* '0' */
106:
    call .Ltramp_putc
    shlq $4, %rcx
    decl %r8d
    jnz 104b
    ret

/* 诊断字符串 (只在开关打开时存在)。放在 .size 之后: 控制流永远不会落到它上面。 */
.Ltramp_prefix:
    .asciz "[tramp] regs=0x"
.Ltramp_mid:
    .asciz " rip=0x"
#endif

/* 声明不需要可执行栈, 避免 ld 产生 RWX 段 */
.section .note.GNU-stack, "", @progbits
