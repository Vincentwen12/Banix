/* Banix — 上下文切换 (x86_64, 阶段 3)
 *
 * 帧契约的唯一权威是 include/kernel/sched.h 里 context_switch 的注释。这里把它
 * 逐字段实现; 任何一边改动都必须同步另一边。
 *
 * 保存下来的那段栈内存 (prev->rsp 指向它), 自**低**向**高**:
 *
 *      r15, r14, r13, r12, rbx, rbp, rflags, retaddr
 *
 * 所以 pushfq 必须最先压 (它落在最高地址), 六个 callee-saved 寄存器随后,
 * 最后压的是 r15 —— 它位于最低地址, 也就是 prev->rsp 指向的那一格。
 * 恢复时严格逆序: 6 次 pop -> popfq -> ret。
 *
 * 为什么 RFLAGS 必须进帧: 上下文切换不能靠"CPU 当前的 IF"来传递中断使能状态。
 * 一个在 IF=1 下主动让出的线程, 若恢复后继续带着"另一线程在 ISR 里被抢占时的
 * IF=0"运行, 中断会被意外长期关闭。**popfq 放在所有 GPR 恢复之后、紧邻 ret** ——
 * 于是"IF 从 0 变回原值"的窗口只剩一条 ret 指令, 而 ret 本身不依赖中断。
 *
 * 为什么只保存 6 个寄存器: caller-saved 的那几个由 SysV ABI 规定"调用返回后
 * 不再可信", 调用方在 call context_switch 之前就已经接受了这一点, 不需要保存。
 * rbx / rbp / r12-r15 是 callee-saved, 必须保存, 否则被切走的函数恢复后会看到
 * 变了的帧指针或局部变量。
 */

.section .text

/* void context_switch(struct kthread *prev (rdi), struct kthread *next (rsi)); */
.global context_switch
.type context_switch, @function
context_switch:
    pushfq                  /* 最高地址: 最后被恢复 */
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15              /* 最低地址: prev->rsp 指向的就是这一格 */

    movq %rsp, (%rdi)       /* prev->rsp = RSP (rsp 是 struct kthread 偏移 0 的字段) */
    movq (%rsi), %rsp       /* RSP = next->rsp (可能指向另一个线程的帧, 也可能是伪造帧) */

    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    popfq                   /* 所有 GPR 恢复之后才恢复 IF; 紧邻 ret */
    ret
.size context_switch, . - context_switch

/*
 * 新线程的着陆点 (伪造帧里写的"返回地址")。
 *
 * 进入时的栈状态: 伪造帧是 8 个 qword (6 个寄存器 + rflags + retaddr),
 * context_switch 把它们全部弹掉后由 ret 弹出 retaddr, 于是 RSP = stack_top - 8,
 * 即 RSP ≡ 8 (mod 16) —— 与"一次正常 call 的入口"完全一致。
 *
 * 但 SysV ABI 要求**函数入口** RSP ≡ 8 (mod 16) (等价于 call 指令处 RSP ≡ 0),
 * 而这里再 call kthread_start 又会压 8 字节, 使被调函数的入口变成 ≡ 0 —— 违反
 * ABI (GCC 一旦需要 16 字节对齐的局部对象就会用 movaps, 直接 #GP)。
 * 因此这里做一次**自纠正**: RSP ≡ 8 时减 8 变成 ≡ 0 再 call; 已经是 ≡ 0 就不动。
 * 写成"看情况校正"而不是固定 sub $8, 就不必依赖"伪造帧按哪种对齐约定构造"这个
 * 易错假设。
 *
 * 本函数**不读任何结构体字段**: kthread_start 需要的信息全部由它自己调
 * sched_current() 取得, 于是 switch.S 与 TCB 布局完全解耦。
 * kthread_start 永不返回; 万一返回, ud2 立刻把"契约被破坏"变成确定的陷阱,
 * 而不是继续跑在一块已经被弹空的栈上。
 */
.global kthread_entry_trampoline
.type kthread_entry_trampoline, @function
kthread_entry_trampoline:
    cld                     /* 明确 DF=0: 后面是 C 代码, 依赖方向标志为 0 */
    testq $8, %rsp          /* ZF=1 表示 RSP 已经 ≡ 0 (mod 16) */
    jz 1f
    subq $8, %rsp           /* RSP ≡ 8 -> 8-8 ≡ 0: 满足 call 指令处的对齐要求 */
1:
    call kthread_start
    ud2                     /* kthread_start 是 noreturn; 返回即违约, 立刻陷阱 */
.size kthread_entry_trampoline, . - kthread_entry_trampoline

/* 声明不需要可执行栈, 避免 ld 产生 RWX 段 */
.section .note.GNU-stack, "", @progbits
