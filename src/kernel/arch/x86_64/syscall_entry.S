/* Banix — Linux `syscall`/`sysretq` 入口 (x86_64, L0)
 *
 * 权威: docs/linux-abi.md §2 (入口顺序 + MSR 值 + 5 条 sysretq 坑)。
 * 与 **原生 `int $0x80` 路径完全无关**: 那条路在 isr.S/idt.c 里, 本文件不动它。
 *
 * ---------------------------- 入口做什么 ----------------------------
 *   1. 把**用户 RSP** 存进**早期 ctx** 的 rsp 槽 (偏移 120)。`syscall` 只切 CS/SS/RIP/RFLAGS,
 *      **不切 RSP** (docs §2.3 的 ★), 所以此刻 %rsp 还是用户的;
 *   2. 立刻 `lea` 切到**早期栈** (16 KiB 静态)。不切的话用户栈会被内核当栈用;
 *   3. 快照 16 个用户寄存器到早期 ctx (布局 = struct linux_user_regs, 见
 *      include/kernel/linux.h 的 _Static_assert)。其中 rflags 来自 %r11、rip 来自 %rcx ——
 *      那是 `syscall` 指令的副作用, 不是我们读的;
 *   4. **【per-thread 路径, -DPER_THREAD_SYSCALL_STACK】** 取当前 TCB, 把早期快照**拷进**
 *      `tcb->syscall_ctx`, 并把 %rsp 换到 `tcb->syscall_stack_top` —— 即本线程**自己的**
 *      syscall 栈。此后本文件所有 ctx 访问都走一个**寄存器持有的 ctx 指针** (%rbx);
 *   5. 按 Linux 约定把参数装进 C 调用寄存器 (nr=rax, a0..a5=rdi,rsi,rdx,r10,r8,r9) 并
 *      `call linux_syscall_dispatch`。Linux 的参数寄存器顺序与原生 dispatch 的**前 6 个
 *      恰好相同**, 所以这里不需要重排; a5 (Linux %r9) 是第 7 个实参, 走栈 (见下);
 *   6. 返回值写回**快照的 rax 槽** —— 刻意**不用 %rbx 暂存**: glibc 把函数指针放在 rbx 跨
 *      syscall, 覆盖它会 `call *%rbx` 跳到堆地址 ⇒ NX #PF (docs §2.3 第 1 条);
 *   7. 弹回 16 个寄存器, 恢复用户 RSP, 然后 `sysretq` (RIP<-%rcx, RFLAGS<-%r11)。
 *
 * ---------------------------- 为什么需要 per-thread 栈/ctx ----------------------------
 * 旧的单份全局 `linux_user_ctx` + 单份全局栈只在"号位不阻塞"时够用。一旦某个 Linux 号位
 * 在 dispatch 内部**让出/阻塞**, 换出时保存的 RSP 指向那份**全局栈**; 另一个线程再进 syscall
 * 就复用同一份栈与同一份快照 ⇒ 醒来时在**别人的栈**上继续 ⇒ 覆盖已保存的帧槽 (**包括返回
 * 地址**) ⇒ `ret` 到一个被**零扩展**的地址 ⇒ 取指 #PF。真机现场正是这个形状:
 *   exception 0x0e (#PF) error=0x10 (bit4 = 指令取指)
 *   pf: kernel-mode page fault at cr2=0x000000008001c9a1 rip=0xffffffff8001c9a1
 *   ⇒ cr2 与 rip **只差高 32 位** = 同一个地址被砍成 32 位 = 返回地址被截断。
 * `ld.so` 真正开始装载后这条路才会稳定触发 (它会阻塞), 所以它"现在才"暴露。
 *
 * 设计要点 (改动顺序不可换, 每一处都有理由):
 *   (a) **先快照 16 个寄存器, 再 call sched_current()**。顺序绝不能反: C 会破坏
 *       rax/rdi/rsi, 而**号位与参数就在里面**; 先调用就等于把号码与参数交给编译器踩。
 *   (b) 早期 ctx 是**共享的**, 但它只在"入口 → 拷进 TCB ctx"这一小段里被使用。这段期间
 *       **中断是关的**: FMASK = TF|IF|DF 在 `syscall` 进入时已清掉 IF (`movq ...%rsp` 之后
 *       才可能在 sysretq 前用 `orq $0x200,%r11` 恢复), 所以单核上不会有另一个线程/中断在这里
 *       插进来复用早期 ctx。**这个前提必须写在代码里**, 因为它是这段共享期的唯一依据。
 *   (c) **绝不在没有 TCB 的情况下静默退化到共享栈**: `tcb` 存在但 `syscall_stack`/`syscall_ctx`
 *       为空 ⇒ 显式 `-ENOMEM` (写进早期 ctx 的 rax 槽, 从**早期 ctx** 恢复并 sysretq)。
 *       "静默退化"= 缺陷原地复发, 只是更难查。
 *   (d) **%rbx 在 per-thread 路径里是 ctx 指针**, 所以它在恢复时必须**最后一个**弹回
 *       (在此之前所有 CTX() 访问都要用它)。
 *
 * ---------------------------- 两个必须显式处理的坑 ----------------------------
 * (A) **RFLAGS 里的 IF 必须显式置 1**。FMASK = TF|IF|DF 会在入口把这些位从 R11 里**清掉**,
 *     所以 R11 保存的是"已经关掉 IF"的值。若原样 sysretq 回去, 用户态会**带着 IF=0 继续跑**
 *     ⇒ 定时器再也不来 ⇒ 表现为"整机停止前进但无 panic"。这里显式 `orq $0x200, %r11`。
 *     (不去赌硬件在 sysret 时是否强制 IF=1 —— 显式写死才可预测。)
 * (B) **exit/exec/信号不能靠 sysretq 回旧帧** (docs §2.3 第 3 条)。本入口的处理方式是:
 *     分派器里 exit/exit_group 走 `kthread_exit()` **永不返回**, 所以根本走不到 sysretq;
 *     exec 与信号属 L1/L2, 到那时要在离开入口前重建帧 (本文件预留了快照里的完整 16 寄存器
 *     现场: rax/rip/rflags/rsp 都在, 重建 syscall-return 帧所需的一切都在里面)。
 *
 * ---------------------------- 一个被顺带修掉的旧缺陷 ----------------------------
 * 旧代码在**参数装载之后**才跑 LINUX_TRACE 的三个标记块, 而那几个助手按它们自己的注释就会
 * 破坏 %rsi/%rdx/%rcx/%r8/%r9 (`%rsi` 见 .Lsys_puts, `%rdx` 见 .Lsys_putc,
 * `%rcx/%rdx/%r8/%r9` 见 .Lsys_putdec) —— 也就是**trace 构建下 dispatch 拿到的是被踩过的参数**。
 * 现在参数改为在**所有 trace 助手之后**、调用之前才装载 (见 .Lsys_have_ctx), 两条路径都修好。
 *
 * ---------------------------- 不做/不假设 ----------------------------
 *   - **不做 swapgs**: Banix 目前没有基于 GS 的 per-CPU 数据, 原生路径也不 swapgs。将来若引入
 *     per-CPU GS, 必须在入口与 sysretq 前各补一次 swapgs (否则 FS/GS base 与 per-CPU 指针错乱)。
 *   - **不在 Ring 0 里执行 `syscall`**: 该指令只有 CPL>0 合法, Ring 0 执行是 #UD (docs §2.3)。
 *   - **不动 TSS.rsp0**: 中断入口用的是**线程内核栈** (`tss_set_rsp0`), 与这里的 syscall 栈是
 *     两个不同的栈; 本文件只切 syscall 栈。
 *   - 早期路径 (还没有 TCB) 仍然使用共享的静态 ctx/栈: **仅早期可用, 不可重入**, 见 (b)。
 */

/* 栈底哨兵魔数 (与栈尺寸) —— 与 sched.c **同一来源**, 依据见该头文件里的 -fstack-usage 实测数字 */
#include <kernel/syscall_stack.h>

.section .text

/*
 * struct kthread 里本文件需要的字段偏移。
 * 数值来源: **编译 build/offprobe.c** (对真实头文件取 offsetof) 得到的, **不是手数的**。
 * include/kernel/sched.h 里有等值的 _Static_assert: 结构体一旦移动, **C 构建先失败**,
 * 强制同一次改动里更新这里。猜偏移 = 入口取错地址 = 静默毁掉用户寄存器现场。
 */
#define KTHREAD_SYSCALL_STACK      208      /* tcb->syscall_stack    (per-thread 16 KiB) */
#define KTHREAD_SYSCALL_STACK_TOP  216      /* tcb->syscall_stack_top (16 字节对齐)       */
#define KTHREAD_SYSCALL_CTX        224      /* tcb->syscall_ctx       (128 字节快照)      */

/*
 * ctx 访问的唯一出入口。
 *   - 新路径: %rbx 持有 ctx 指针 (TCB 的 syscall_ctx, 或早期路径下的早期 ctx);
 *   - 旧路径: 与改动前逐字一致, 仍然 RIP 相对地访问全局 linux_user_ctx。
 * 所有 20 处 ctx 访问都写成 CTX(偏移), 这样"哪条路径用哪个 ctx"只有一个地方决定。
 * 注意: KTHREAD_* 那三个偏移是 **struct kthread 的**, 不要与 ctx 内部偏移 (0/8/.../120) 混用。
 */
/*
 * 【默认打开 per-thread syscall 栈/ctx (A1)】
 * 曾经的写法是 `#if PER_THREAD_SYSCALL_STACK`, 而 build.ps1 **从不**定义它 ⇒ 默认永远走
 * `#else`(单个共享全局 linux_user_ctx + 静态栈) ⇒ A1 的"每线程 syscall 栈"从未编进默认镜像,
 * `tcb->syscall_ctx` 也从未被赋值。后果: 默认构建里所有线程共用一份 syscall 上下文/栈 ——
 * 单线程自检看不出, 但是可重入性/多进程的正确性地雷。
 *
 * 现在**默认 1**, 且允许外部显式关闭: `-DPER_THREAD_SYSCALL_STACK=0`。
 * 为什么不用 `#ifdef`: build.ps1 把 `BANIX_DIAG` 里的名字当 `-D` 传进来, 而硬化集含 `-Wundef`
 * ⇒ 未定义宏出现在 `#if` 里会被 -Werror 打成错误。所以这里先 `#ifndef` 兜底定义, 再 `#if` 判断:
 *   - 什么都不传            => 1 (默认 per-thread) ✓
 *   - -DPER_THREAD_SYSCALL_STACK     (BANIX_DIAG 的写法) => 1 ✓ 不冲突
 *   - -DPER_THREAD_SYSCALL_STACK=0   => 0 (回旧共享路径, 仅用于对照实验)
 */
#ifndef PER_THREAD_SYSCALL_STACK
#define PER_THREAD_SYSCALL_STACK 1
#endif

#if PER_THREAD_SYSCALL_STACK
#define CTX(off) off(%rbx)
#else
#define CTX(off) linux_user_ctx+off(%rip)
#endif

.global syscall_entry
.type syscall_entry, @function
syscall_entry:
    /* 1) 存用户 RSP (此刻 %rsp 仍是用户的), 并切到早期栈 */
    movq %rsp, linux_user_ctx+120(%rip)
    leaq linux_ksyscall_stack_top(%rip), %rsp

    /*
     * 2) 快照 16 个寄存器到**早期 ctx**。栈已切好, 但 %rsp 槽用的是上面存下的用户值,
     *    不是现在的 %rsp。**必须在下一次 C 调用之前完成** (见文件头 (a))。
     */
    movq %rax, linux_user_ctx+0(%rip)
    movq %rdi, linux_user_ctx+8(%rip)
    movq %rsi, linux_user_ctx+16(%rip)
    movq %rdx, linux_user_ctx+24(%rip)
    movq %r10, linux_user_ctx+32(%rip)
    movq %r8,  linux_user_ctx+40(%rip)
    movq %r9,  linux_user_ctx+48(%rip)
    movq %r11, linux_user_ctx+56(%rip)          /* rflags: syscall 副作用 */
    movq %rcx, linux_user_ctx+64(%rip)          /* rip:    syscall 副作用 */
    movq %rbx, linux_user_ctx+72(%rip)
    movq %rbp, linux_user_ctx+80(%rip)
    movq %r12, linux_user_ctx+88(%rip)
    movq %r13, linux_user_ctx+96(%rip)
    movq %r14, linux_user_ctx+104(%rip)
    movq %r15, linux_user_ctx+112(%rip)

#if PER_THREAD_SYSCALL_STACK
    /*
     * 3) per-thread 栈 + ctx。
     *    `call sched_current` 会破坏 rax/rdi/rsi 等 caller-saved 寄存器 —— 号码与参数
     *    已经快照过了, 所以此刻调用是安全的 (这就是 (a) 的"顺序不能反")。
     *    返回值在 %rax (struct kthread *); 早期 (还没 TCB) 时为 NULL。
     */
    call sched_current
    testq %rax, %rax
    je    .Lsys_early_ctx

    movq  KTHREAD_SYSCALL_CTX(%rax), %rbx        /* rbx = tcb->syscall_ctx   */
    movq  KTHREAD_SYSCALL_STACK_TOP(%rax), %rdx  /* rdx = tcb->syscall_stack_top */
    movq  KTHREAD_SYSCALL_STACK(%rax), %r12      /* r12 = tcb->syscall_stack (= 栈底, 哨兵地址) */

    /* (c) 有 TCB 但没栈/没 ctx: 显式 -ENOMEM, 绝不静默退化到共享栈 */
    testq %rbx, %rbx
    je    .Lsys_no_mem
    testq %rdx, %rdx
    je    .Lsys_no_mem
    testq %r12, %r12
    je    .Lsys_no_mem

    movq  %rdx, %rsp                             /* 现在才切到本线程自己的 syscall 栈 */

    /*
     * 栈底哨兵: **每次进入重写一次**。位置 = 栈的**最低那个字** (栈向低地址增长,
     * 所以栈底就是 tcb->syscall_stack 本身)。派发返回后校验它; 被改写 ⇒ 栈已经写到底,
     * 绝不返回 (见下面 .Lsys_stack_over)。
     * 为什么每次重写而不是分配时写一次: 若某次进入合法地用到了栈底附近, 哨兵就永久失效,
     * 之后每一次都误报 —— 每次进入重写才让"这一次有没有写到底"这个问题可回答。
     * %r12/%r13 是 callee-saved ⇒ 跨 linux_syscall_dispatch 安全 (C 不会破坏它们)。
     */
    movq  %rdx, %r13                             /* r13 = 栈顶 (溢出诊断要用) */
    /* 注意: x86 没有 "movq $imm64, 内存" 这种编码 (只有 imm32 符号扩展) ⇒ 必须过寄存器。
     * 此处 %rax 已经是 TCB 指针且三个字段都已读出, 可以当临时寄存器。 */
    movabsq $SYSCALL_STACK_SENTINEL, %rax
    movq  %rax, (%r12)

    /*
     * 早期 ctx -> 本线程 ctx (16 个 qword)。
     * 方向: FMASK 已清 DF, 所以 `rep movsq` 是**递增**方向, 与期望一致。
     * 破坏 %rsi/%rdi/%rcx (全是 caller-saved 且都已快照) ⇒ 参数在下面重新装载。
     * 保留 %rbx (ctx 指针) 与 %rax。
     */
    leaq  linux_user_ctx(%rip), %rsi
    movq  %rbx, %rdi
    movl  $16, %ecx
    rep movsq
    jmp   .Lsys_have_ctx

.Lsys_early_ctx:
    /* 早期: 还没有 TCB ⇒ 继续用静态 ctx 与静态栈。**仅早期可用、不可重入** (见文件头 (b)):
     * 这段共享期之所以安全, 是因为 IF 在入口被清掉, 单核上不会有第二个入口插进来。 */
    leaq  linux_user_ctx(%rip), %rbx
    jmp   .Lsys_have_ctx

.Lsys_no_mem:
    /* (c) 错误码写进**早期 ctx** 的 rax 槽, 并从**早期 ctx** 恢复 (此刻 %rsp 还在早期栈上,
     *    从未切到共享/本线程栈) ⇒ sysretq 回去时用户看到的是 -ENOMEM, 不是坏现场。 */
    movq  $-12, linux_user_ctx+0(%rip)           /* -ENOMEM */
    leaq  linux_user_ctx(%rip), %rbx
    jmp   .Lsys_restore

.Lsys_stack_over:
    /*
     * per-thread syscall 栈溢出: 栈底哨兵被改写 (由派发返回后的校验跳到这里)。
     * 调用 C 侧处理函数, 参数按 SysV: %rdi=stack_base, %rsi=stack_top,
     * %rdx=expected, %rcx=actual。
     * **必须先把 %rsp 换到早期静态栈**: 本线程的 syscall 栈此刻已经被写坏, C 函数的帧
     * 绝不能落在它上面。处理函数**永不返回** (打印可读诊断 + 显式终止该线程)。
     */
    movq    (%r12), %rcx                         /* actual   */
    movq    %r12, %rdi                           /* base     */
    movq    %r13, %rsi                           /* top      */
    movabsq $SYSCALL_STACK_SENTINEL, %rdx        /* expected */
    leaq    linux_ksyscall_stack_top(%rip), %rsp
    call    linux_syscall_stack_overflow          /* noreturn */
    ud2                                           /* 到不了这里 */
#endif

.Lsys_have_ctx:
#ifdef LINUX_TRACE
    /* 标记 1/3: [SYS] enter nr=<十进制>。位置: ctx 已就绪、参数装载之前。
     * 看到它就说明这次 syscall 真进了 handler, 且 ctx 可读写 (排除"第二次入口 RSP 已坏")。 */
    leaq .Lsys_s_enter(%rip), %rsi
    call .Lsys_puts
    movq CTX(0), %rax
    call .Lsys_putdec
    movb $0x0a, %al
    call .Lsys_putc
#endif

    /*
     * 4) 参数: Linux 约定 (nr=rax, a0..a5=rdi,rsi,rdx,r10,r8,r9) 恰好等于 C 约定。
     *    **必须放在所有 trace 助手之后**: 那些助手会破坏 %rsi/%rdx/%rcx/%r8/%r9
     *    (见各助手自己的注释), 提前装载等于把被踩过的值交给 dispatch。 */
    movq CTX(0),  %rdi
    movq CTX(8),  %rsi
    movq CTX(16), %rdx
    movq CTX(24), %rcx
    movq CTX(32), %r8
    movq CTX(40), %r9

    /* a5 (Linux %r9) is the 7th C argument => it MUST go on the stack (SysV), otherwise the
     * callee reads stack garbage (real bug: mmap offset arrived as 0x9). 16 bytes keeps the
     * 16B alignment the C ABI requires at the call site, and subq/addq stay paired so %rsp is
     * balanced on both sides. %rax is reloaded from the return value right after, so clobbering
     * it here is harmless. (Two places in this file move %rsp -- here and the final switch to
     * the user stack -- and they are the easiest thing to get wrong.) */
    subq $16, %rsp
    movq CTX(48), %rax
    movq %rax, (%rsp)
    call linux_syscall_dispatch
    addq $16, %rsp

#ifdef LINUX_TRACE
    /* 标记 2/3: [SYS] ret nr=<n> rax=<有符号十进制>。位置: dispatch 返回后、恢复寄存器前。
     * 有 enter 无 ret ⇒ 崩在 dispatch 内部; 有 ret 无下次 enter ⇒ 崩在 sysretq 那一步。 */
    movq %rax, %r15                             /* 暂存返回值 (助手不碰 %r15…) */
    leaq .Lsys_s_ret(%rip), %rsi
    call .Lsys_puts
    movq CTX(0), %rax
    call .Lsys_putdec
    leaq .Lsys_s_rax(%rip), %rsi
    call .Lsys_puts
    movq %r15, %rax
    call .Lsys_putdec
    movb $0x0a, %al
    call .Lsys_putc
    movq %r15, %rax                             /* 还原 dispatch 的返回值 */
#endif

    /* 5) 返回值写回快照的 rax 槽 (不用 %rbx 暂存) */
    movq %rax, CTX(0)

    /*
     * 6) 栈底哨兵校验 —— **派发之后、恢复现场/sysretq 之前**。
     *    栈的最低那个字若不再是魔数, 说明这次调用已经把栈用到底 (或写到界外), 而栈上
     *    正躺着派发器的返回地址链 ⇒ 绝不能继续恢复并 sysretq (那正是"内核在无关函数里
     *    取指 #PF, cr2/rip 只差高 32 位"的来源) ⇒ 走 .Lsys_stack_over 响亮失败。
     *    此处 %rax 已经写回 ctx, 所以拿 %rax/%rdx 当临时寄存器是安全的。
     */
#if PER_THREAD_SYSCALL_STACK
    movq    (%r12), %rax
    movabsq $SYSCALL_STACK_SENTINEL, %rdx
    cmpq    %rdx, %rax
    jne     .Lsys_stack_over
#endif

.Lsys_restore:
    /* 6) 恢复 16 个寄存器; %rsp 放到最后再动 (下面还要用内核栈寻址) */
    /* (3) ??????? IA32_FS_BASE (????? caller-saved, ???????????)? */
    call linux_restore_fs_base

    movq CTX(8),   %rdi
    movq CTX(16),  %rsi
    movq CTX(24),  %rdx
    movq CTX(32),  %r10
    movq CTX(40),  %r8
    movq CTX(48),  %r9
    movq CTX(80),  %rbp
    movq CTX(88),  %r12
    movq CTX(96),  %r13
    movq CTX(104), %r14
    movq CTX(112), %r15
    movq CTX(0),   %rax

    /* sysretq 的输入: RCX=RIP, R11=RFLAGS */
#ifdef LINUX_TRACE
    /*
     * 标记 3/3: [SYS] user rip=0x<16 hex>。
     * **必须打在这一行之前**: 下面的助手会破坏 %rax/%rcx/%rdx/%rsi/%r8/%r9 —— 而 RCX/R11
     * 正是 sysretq 的输入 (RIP/RFLAGS)。所以先打标记, 再从快照装载它们, 中间不能再 call。
     * 看到它 ⇒ 已经走到"要回用户态"那一步 (RIP 就是快照里的用户返回点)。
     */
    leaq .Lsys_s_user(%rip), %rsi
    call .Lsys_puts
    movq CTX(64), %rax                          /* 用户 RIP (快照的 rip 槽) */
    call .Lsys_puthex64
    movb $0x0a, %al
    call .Lsys_putc
#endif
    /*
     * 【真缺陷修复 / 诊断构建纪律】标记 3/3 的助手会踩掉 %rax/%rcx/%rdx/%rsi/%r8/%r9
     * (见各助手自己的注释), 而它们排在恢复块之后 ⇒ 之前只重新装载了 %rcx/%r11,
     * **%rax 没有** ⇒ 每次 syscall 的返回值被 trace 破坏。真机现象 (crash-dump 实测):
     * `-Tag ldx` + LINUX_TRACE 下 `[linux] spawn(/bin/ldsotest) rc=127`, 无 trace 时 rc=0
     * (ld.so 拿到垃圾返回值)。现在把所有**可能被助手踩掉的槽**在返回前统一重装一遍
     * (纯装载、幂等、便宜)。%rbp/%r12-%r15 是 callee-saved、助手不碰; %rbx 最后单独恢复。
     * ⇒ 纪律: **任何 BANIX_DIAG 构建产出的镜像都不得作为验收对象**; 验收 = 干净构建 + 严格整行断言。
     */
    movq CTX(0),   %rax
    movq CTX(8),   %rdi
    movq CTX(16),  %rsi
    movq CTX(24),  %rdx
    movq CTX(32),  %r10
    movq CTX(40),  %r8
    movq CTX(48),  %r9
    movq CTX(64), %rcx
    movq CTX(56), %r11
    orq  $0x200, %r11                           /* (A) 显式把 IF 打开, 见文件头 */
    movq CTX(120), %rsp                         /* 用户 RSP (最后一步才换栈) */
    /*
     * %rbx **必须最后恢复**: per-thread 路径下它是 ctx 指针, 先恢复它就没有可用的 ctx 了。
     * 这一行之后只允许 `sysretq` —— 不许再有栈操作/调用 (此刻 %rsp 已经是用户栈)。
     */
    movq CTX(72), %rbx
    sysretq
.size syscall_entry, . - syscall_entry

/*
 * 早期 syscall 栈 + 早期用户寄存器快照。
 * 只读代码段放不下可写数据, 所以放 .bss; 栈顶按 16 字节对齐 —— SysV 要求 `call` 指令处
 * %rsp 16 对齐 (被调函数入口 ≡8), 这样 C 侧一进来就是合法状态。
 *
 * 【重要】在 -DPER_THREAD_SYSCALL_STACK 下这两份**只是早期/临时**用途:
 *   - linux_ksyscall_stack: 入口到"切到本线程 syscall 栈"之间这几条指令的栈;
 *   - linux_user_ctx     : 早期快照暂存区 (随后拷进 tcb->syscall_ctx)。
 * 它们**不再**是 dispatch 期间使用的栈/ctx, 所以不会因为阻塞而被复用。
 */
.section .bss
.align 16
.global linux_ksyscall_stack
linux_ksyscall_stack:
    .skip 16384                                 /* 16 KiB, 见 docs §2.1 */
.global linux_ksyscall_stack_top
linux_ksyscall_stack_top:

.align 16
.global linux_user_ctx
linux_user_ctx:
    .skip 128                                   /* struct linux_user_regs = 16 x 8 */

#ifdef LINUX_TRACE
.section .text                          /* 助手与字符串都在 .text: 上面刚切到 .bss, 这里必须切回来 */
/*
 * 诊断输出助手 (仅 LINUX_TRACE 下编译; 与 TRAMP_TRACE 同一套裸 COM1: 不取锁、不用 C 栈对象)。
 * **硬约束: 绝不碰 callee-saved 寄存器 %rbx/%rbp/%r12-%r15** —— 调用点用 %r15 暂存 dispatch
 * 的返回值, 而 %rbx/%rbp/%r12/%r14 稍后要从快照恢复; 更重要的是 per-thread 路径下
 * **%rbx 就是 ctx 指针**, 碰了它后面所有 CTX() 访问都会取错地址。
 * (这些助手会破坏 %rsi/%rdx/%rcx/%r8/%r9 ⇒ 入口把参数装载放在它们**之后**。)
 * 轮询 LSR 的 THR-empty 位 (bit5) 再写数据口; 端口不存在时 inb 读回 0xff, bit5 仍为 1 ⇒
 * 一定前进, 不会忙等挂死。
 */
.Lsys_putc:                             /* 入: %al = 字符; 破坏 %rdx */
    pushq %rax
    movw $0x03fd, %dx
301:
    inb %dx, %al
    testb $0x20, %al
    jz 301b
    movw $0x03f8, %dx
    popq %rax
    outb %al, %dx
    ret

.Lsys_puts:                             /* 入: %rsi = NUL 结尾串; 破坏 %rax/%rsi */
302:
    movb (%rsi), %al
    testb %al, %al
    jz 303f
    incq %rsi
    call .Lsys_putc
    jmp 302b
303:
    ret

.Lsys_putdec:                           /* 入: %rax = 有符号十进制; 破坏 %rax/%rcx/%rdx/%r8/%r9 */
    testq %rax, %rax
    jns 304f
    pushq %rax                          /* 【必须】先存下来: 下面的 movb 会写坏 %al,
                                         * 否则 -38 会被打印成 -211 (真踩过一轮) —— 会打印错
                                         * 数字的仪器比没有仪器更危险。 */
    movb $0x2d, %al                     /* '-' */
    call .Lsys_putc
    popq %rax
    negq %rax                           /* 负数按二进制补码取反即得无符号幅值 */
304:
    movq %rax, %r8
    movl $10, %r9d
    xorl %ecx, %ecx
305:
    movq %r8, %rax
    xorl %edx, %edx
    divq %r9                            /* rdx:rax / 10 -> 商 %rax, 余 %rdx */
    movq %rax, %r8
    addl $0x30, %edx                    /* '0' + 余数 */
    pushq %rdx                          /* 低位先出, 所以在栈上倒序攒 */
    incl %ecx
    testq %r8, %r8
    jnz 305b
306:
    popq %rax
    call .Lsys_putc
    decl %ecx
    jnz 306b
    ret

.Lsys_puthex64:                         /* 入: %rax = 64 位值; 破坏 %rax/%rcx/%r8 */
    movq %rax, %rcx
    movl $16, %r8d
307:
    movq %rcx, %rax
    shrq $60, %rax
    andl $0x0f, %eax
    cmpl $10, %eax
    jb 308f
    addl $0x57, %eax                    /* 'a' - 10 */
    jmp 309f
308:
    addl $0x30, %eax
309:
    call .Lsys_putc
    shlq $4, %rcx
    decl %r8d
    jnz 307b
    ret

/* 诊断字符串: 放在所有函数之后, 控制流永远落不到这里 */
.Lsys_s_enter:
    .asciz "[SYS] enter nr="
.Lsys_s_ret:
    .asciz "[SYS] ret nr="
.Lsys_s_rax:
    .asciz " rax="
.Lsys_s_user:
    .asciz "[SYS] user rip=0x"
#endif

/* 声明不需要可执行栈, 避免 ld 产生 RWX 段 */
.section .note.GNU-stack, "", @progbits
