/* Banix — x86_64 异常桩与公共入口
 *
 * 用 gcc -x assembler-with-cpp 汇编 (GAS 语法), 不使用 nasm。
 *
 * 栈帧契约 (与 include/kernel/isr.h 的 struct regs 严格一一对应):
 *
 *   CPU 在进入异常处理时先压 RFLAGS, CS, RIP; 带错误码的异常再压 error code。
 *   因此 CPU 压完后 (栈向低地址生长):
 *       [rsp+0]  = error code (仅带错误码的向量有)  或  RIP
 *       [rsp+8]  = RIP
 *       [rsp+16] = CS
 *       [rsp+24] = RFLAGS
 *
 *   桩必须补出一个 (vector, error_code) 对, 且 vector 在低地址、error_code 在高地址:
 *       带错误码: 只需 push $vector        -> [rsp]=vector, [rsp+8]=error code
 *       无错误码: push $0 ; push $vector   -> [rsp]=vector, [rsp+8]=0, [rsp+16]=RIP
 *
 *   然后 isr_common 依次 push:
 *       rax, rbx, rcx, rdx, rsi, rdi, rbp, r8, r9, r10, r11, r12, r13, r14, r15
 *   最后压入的 r15 位于最低地址, 所以 RSP 正好指向 struct regs 的第一个字段 r15,
 *   内存从低到高依次是:
 *       r15 r14 r13 r12 r11 r10 r9 r8 rbp rdi rsi rdx rcx rbx rax
 *       vector error_code rip cs rflags
 *   与 isr.h 的字段声明逐字段一致。改变这里的任何一条 push, 都必须同步改 isr.h。
 *
 * 阶段 0/1 全程不 sti: 不出现嵌套异常, 现场完全确定。
 *
 * 阶段 2 扩展 (栈帧契约一个字都没改):
 *   - 新增 irq_stub_table: 0x20..0x4F 共 48 个桩, 每桩压入**真实**向量号,
 *     这样 isr_dispatch 才能查到该向量注册的处理函数, 并在返回后正常 iretq;
 *   - 新增 isr_spurious: 0xFF (LAPIC spurious) 专用门, 只 iretq (不 EOI/不 panic);
 *   - isr_unexpected 的哨兵改成 0x100 (0xFF 现在是真实向量号了)。
 * isr_common 因此现在既能"停机报错", 也能"处理完中断正常回到被打断的代码"。
 */

.section .text

/* ------------------------------------------------------------------------- */
/* 异常桩                                                                    */
/* ------------------------------------------------------------------------- */

/* 无 CPU 错误码的向量: 补压一个 0 占位, 再压向量号 */
.macro ISR_NOERR num
.global isr\num
.type isr\num, @function
isr\num:
    pushq $0
    pushq $\num
    jmp isr_common
.size isr\num, . - isr\num
.endm

/* 带 CPU 错误码的向量: CPU 已经压好错误码, 这里只补压向量号 */
.macro ISR_ERR num
.global isr\num
.type isr\num, @function
isr\num:
    pushq $\num
    jmp isr_common
.size isr\num, . - isr\num
.endm

/*
 * "带错误码"的向量集合恰好是 {8,10,11,12,13,14,17,21,29,30}。
 * 其余 0-31 号 (含 int3/#BP、#UD 等) CPU 不压错误码, 必须由桩补 0。
 */
ISR_NOERR 0    /* #DE 除零 */
ISR_NOERR 1    /* #DB 调试 */
ISR_NOERR 2    /* NMI */
ISR_NOERR 3    /* #BP 断点 (int3) */
ISR_NOERR 4    /* #OF 溢出 */
ISR_NOERR 5    /* #BR 越界 */
ISR_NOERR 6    /* #UD 非法指令 */
ISR_NOERR 7    /* #NM 设备不可用 */
ISR_ERR   8    /* #DF 双重故障 (错误码恒为 0, 但 CPU 确实压) */
ISR_NOERR 9    /* 保留 */
ISR_ERR   10   /* #TS 无效 TSS */
ISR_ERR   11   /* #NP 段不存在 */
ISR_ERR   12   /* #SS 栈段错误 */
ISR_ERR   13   /* #GP 通用保护 */
ISR_ERR   14   /* #PF 缺页 */
ISR_NOERR 15   /* 保留 */
ISR_NOERR 16   /* #MF x87 浮点 */
ISR_ERR   17   /* #AC 对齐检查 */
ISR_NOERR 18   /* #MC 机器检查 */
ISR_NOERR 19   /* #XM SIMD 浮点 */
ISR_NOERR 20   /* #VE 虚拟化异常 */
ISR_ERR   21   /* #CP 控制流保护 */
ISR_NOERR 22
ISR_NOERR 23
ISR_NOERR 24
ISR_NOERR 25
ISR_NOERR 26
ISR_NOERR 27
ISR_NOERR 28
ISR_ERR   29   /* #VC SEV-ES */
ISR_ERR   30   /* #SX 安全异常 */
ISR_NOERR 31   /* 保留 */

/*
 * 0x80: 系统调用入口 (阶段 4)。
 *
 * 它与 0..31 号异常用的是**同一套机制**: pushq $0 (占位错误码) + pushq $128
 * (真实向量号) + jmp isr_common。于是 isr_dispatch 看到的 r->vector == 0x80,
 * 才能查到该向量的"要现场"处理函数 (syscall_dispatch), 也才能在没注册时给出
 * 正确诊断 —— 而不是像共享桩那样只压一个哨兵 (那会被当成未知向量 panic)。
 *
 * 门由 idt.c 装成 **DPL=3 的中断门** (0xEE): 用户态能进来, 且进入时 IF=0
 * (为什么不能是陷阱门见 idt.h)。这里只负责栈帧。
 */
ISR_NOERR 128

/*
 * 0x50..0x7F 与 0x81..0xFE 共用的兜底桩。桩里拿不到真实向量号 (CPU 不压), 因此
 * 压入 idt.h 里的哨兵值 IDT_VECTOR_UNEXPECTED (0x100 = 256, 不可能是合法向量);
 * isr_exception_name() 对它返回 NULL, 日志显示 "unknown", 不会被误报成真实异常。
 * 哨兵刻意**不是** 0xFF: 阶段 2 起 0xFF 是 LAPIC spurious 的真实向量号,
 * 已由下面的 isr_spurious 专用门处理。
 * (0x80 有自己的真实桩 isr128, 不再落到这里。)
 */
.global isr_unexpected
.type isr_unexpected, @function
isr_unexpected:
    pushq $0
    pushq $0x100
    jmp isr_common
.size isr_unexpected, . - isr_unexpected

/* ------------------------------------------------------------------------- */
/* 中断桩 0x20..0x4F (48 个, 向量号 = GSI + 0x20)                            */
/* ------------------------------------------------------------------------- */

/*
 * 与异常桩的唯一区别: **每个桩压自己的真实向量号**。阶段 1 的共享桩只有哨兵,
 * 无法区分来源; 中断分发 (查处理函数表 -> 调用 -> 正常返回) 必须知道向量号。
 * 硬件中断一律没有 CPU 错误码, 所以每个桩都要补一个 0 占位, 顺序与异常桩相同:
 * 先 push 占位 error code, 再 push 向量号 (于是 vector 在低地址, 与 struct regs
 * 的 vector/error_code 顺序一致)。
 */
.macro IRQ_STUB num
.global irq\num
.type irq\num, @function
irq\num:
    pushq $0
    pushq $\num
    jmp isr_common
.size irq\num, . - irq\num
.endm

IRQ_STUB 32    /* 0x20 GSI0  */
IRQ_STUB 33    /* 0x21 GSI1  */
IRQ_STUB 34    /* 0x22 GSI2  <- QEMU 的 PIT (ISA IRQ0 经 ISO 覆盖到 GSI2) */
IRQ_STUB 35    /* 0x23 GSI3  */
IRQ_STUB 36    /* 0x24 GSI4  */
IRQ_STUB 37    /* 0x25 GSI5  */
IRQ_STUB 38    /* 0x26 GSI6  */
IRQ_STUB 39    /* 0x27 GSI7  */
IRQ_STUB 40    /* 0x28 GSI8  */
IRQ_STUB 41    /* 0x29 GSI9  */
IRQ_STUB 42    /* 0x2a GSI10 */
IRQ_STUB 43    /* 0x2b GSI11 */
IRQ_STUB 44    /* 0x2c GSI12 */
IRQ_STUB 45    /* 0x2d GSI13 */
IRQ_STUB 46    /* 0x2e GSI14 */
IRQ_STUB 47    /* 0x2f GSI15 */
IRQ_STUB 48    /* 0x30 GSI16 */
IRQ_STUB 49    /* 0x31 GSI17 */
IRQ_STUB 50    /* 0x32 GSI18 */
IRQ_STUB 51    /* 0x33 GSI19 */
IRQ_STUB 52    /* 0x34 GSI20 */
IRQ_STUB 53    /* 0x35 GSI21 */
IRQ_STUB 54    /* 0x36 GSI22 */
IRQ_STUB 55    /* 0x37 GSI23 */
IRQ_STUB 56    /* 0x38 GSI24 */
IRQ_STUB 57    /* 0x39 GSI25 */
IRQ_STUB 58    /* 0x3a GSI26 */
IRQ_STUB 59    /* 0x3b GSI27 */
IRQ_STUB 60    /* 0x3c GSI28 */
IRQ_STUB 61    /* 0x3d GSI29 */
IRQ_STUB 62    /* 0x3e GSI30 */
IRQ_STUB 63    /* 0x3f GSI31 */
IRQ_STUB 64    /* 0x40 GSI32 */
IRQ_STUB 65    /* 0x41 GSI33 */
IRQ_STUB 66    /* 0x42 GSI34 */
IRQ_STUB 67    /* 0x43 GSI35 */
IRQ_STUB 68    /* 0x44 GSI36 */
IRQ_STUB 69    /* 0x45 GSI37 */
IRQ_STUB 70    /* 0x46 GSI38 */
IRQ_STUB 71    /* 0x47 GSI39 */
IRQ_STUB 72    /* 0x48 GSI40 */
IRQ_STUB 73    /* 0x49 GSI41 */
IRQ_STUB 74    /* 0x4a GSI42 */
IRQ_STUB 75    /* 0x4b GSI43 */
IRQ_STUB 76    /* 0x4c GSI44 */
IRQ_STUB 77    /* 0x4d GSI45 */
IRQ_STUB 78    /* 0x4e GSI46 */
IRQ_STUB 79    /* 0x4f GSI47 */

/*
 * LAPIC spurious 向量 (0xFF) 专用门。
 *
 * APIC 的 spurious 中断没有对应的 ISR 位置, 因此**不能写 EOI** (写了会影响真正
 * 在服务的最高优先级中断); 它也没有任何 C 端处理函数可调用 —— 它只是"一个中断
 * 在投递途中消失了"的通知。CPU 已按门压好 RIP/CS/RFLAGS 三个 qword, 直接 iretq
 * 返回即可。这是整份文件里唯一不做栈帧规整的入口, 因为它不需要 C 端参与。
 *
 * 阶段 3 起还要记住: 本路径**不走 irq_eoi(), 也不做 sched_need_resched() 抢占
 * 检查** —— 原因与它不 EOI 相同 (伪中断没有 ISR 位可清, 也就没有"EOI 之后再切"
 * 这个前提)。若此刻确实有线程需要抢占, 由**下一次 tick** 的正常路径补上,
 * 不会丢: need_resched 标志会一直保持, 直到有代码调用 sched_need_resched()
 * 读取它 (读后清除, 见 sched.h) —— 而不经过这里的 tick 路径正是那个读者。
 */
.global isr_spurious
.type isr_spurious, @function
isr_spurious:
    iretq
.size isr_spurious, . - isr_spurious

/* ------------------------------------------------------------------------- */
/* 公共入口                                                                  */
/* ------------------------------------------------------------------------- */

/*
 * 进入时 RSP 指向 (vector, error_code) 对的低地址端 (即 vector), 之后是 RIP/CS/RFLAGS。
 * 退出前必须严格逆序弹回, 再丢掉 vector/error_code 两个 qword, 最后 iretq。
 */
.global isr_common
.type isr_common, @function
isr_common:
#ifdef ISR_NATIVE_FRAME_TRACE
    /*
     * 诊断 (task-77 测量 A): 在**任何 C 代码之前**把 CPU 原生帧的原始拷贝存到全局变量。
     *
     * 目的: 判定"帧里的 RIP 高半是 CPU 真的存下来的" 还是 "进入 C 之后被某处 32 位写覆盖的"。
     * 现象 (两次真机现场): `cr2 == rip & 0xffffffff`, 例如
     *     cr2=0x0000000080027eac  rip=0xffffffff80027eac
     * 若这里存下的原生 RIP 就已经是 0xffffffff...80027eac ⇒ CPU 保存的是高半区地址, 而取指
     * 用的是低地址 ⇒ 问题在"取指按 32 位地址做"那一层 (前缀/段描述符/QEMU)。
     * 若原生 RIP 是 0x0000000080027eac 而 C 侧看到的 r->rip 是高半区 ⇒ **帧在进入 C 之后被覆盖**
     * ⇒ 去抓那个写手 (32 位写覆盖 64 位槽这一族)。
     *
     * 位置约定 (见文件头与 struct regs): 入口处 [rsp]=vector, [rsp+8]=error_code,
     * [rsp+16]=rip, [rsp+24]=cs, [rsp+32]=rflags。
     *
     * **必须注意**: 这里要借用 %rax, 而 %rax 属于被中断的现场 ⇒ 先把它压栈, 用完立刻弹回,
     * 偏移相应 +8。绝不能用任何"稍后要从栈恢复"的寄存器当临时寄存器 (那会污染现场)。
     */
    pushq %rax
    movq  24(%rsp), %rax                    /* 原 [rsp+16] = CPU 压入的 RIP */
    movq  %rax, g_isr_native_rip(%rip)
    movq  32(%rsp), %rax                    /* 原 [rsp+24] = CS */
    movq  %rax, g_isr_native_cs(%rip)
    movq  40(%rsp), %rax                    /* 原 [rsp+32] = RFLAGS */
    movq  %rax, g_isr_native_rflags(%rip)
    movq  16(%rsp), %rax                    /* 原 [rsp+8]  = error_code */
    movq  %rax, g_isr_native_error(%rip)
    popq  %rax                              /* 栈恢复原样, %rax 还原 */
#endif
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %rbp
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    /* SysV ABI: 第一个参数放 RDI —— 即 struct regs * */
    movq %rsp, %rdi
    call isr_dispatch

    /* isr_dispatch 在阶段 0/1 不会返回 (panic 停机); 以下代码保证即使它返回,
       也能原样恢复现场而不是把栈搞乱。 */
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rbp
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rbx
    popq %rax

    addq $16, %rsp   /* 丢弃 vector 与 error_code */
    iretq
.size isr_common, . - isr_common

/* ------------------------------------------------------------------------- */
/* 桩入口地址表: **索引 = 向量号**, 0x00..0x80 (供 idt.c 填门)               */
/* ------------------------------------------------------------------------- */

.section .rodata
.balign 8
.global isr_stub_table
.type isr_stub_table, @object
isr_stub_table:
    /* 0x00..0x1F: CPU 异常 (32 项) —— 位置与阶段 1 完全一致, 不许移动 */
    .quad isr0,  isr1,  isr2,  isr3
    .quad isr4,  isr5,  isr6,  isr7
    .quad isr8,  isr9,  isr10, isr11
    .quad isr12, isr13, isr14, isr15
    .quad isr16, isr17, isr18, isr19
    .quad isr20, isr21, isr22, isr23
    .quad isr24, isr25, isr26, isr27
    .quad isr28, isr29, isr30, isr31

    /*
     * 0x20..0x7F: **有意留白** (全 0)。
     *   0x20..0x4F 的桩在 irq_stub_table 里 (每桩压真实向量号), idt_init 不从本表取;
     *   0x50..0x7F 走共享桩 isr_unexpected, idt_init 直接用符号引用, 也不从本表取。
     * 留出这些槽位只是为了保住"**索引 = 向量号**"这个性质 —— 下面 0x80 要靠它。
     * 因此 idt_init 永远不会读到这些 0; 谁将来要读, 必须同时把这段补成真实地址。
     */
    .zero 8 * (128 - 32)

    /* 0x80: int $0x80 系统调用入口的真实桩 (阶段 4)。
       必须是真实桩而不是共享桩: 共享桩只压哨兵, isr_dispatch 会当成未知向量 panic。 */
    .quad isr128
.size isr_stub_table, . - isr_stub_table

/* ------------------------------------------------------------------------- */
/* 0x20..0x4F 中断桩入口地址表 (供 idt.c 填门)                               */
/* ------------------------------------------------------------------------- */

.balign 8
.global irq_stub_table
.type irq_stub_table, @object
irq_stub_table:
    .quad irq32, irq33, irq34, irq35
    .quad irq36, irq37, irq38, irq39
    .quad irq40, irq41, irq42, irq43
    .quad irq44, irq45, irq46, irq47
    .quad irq48, irq49, irq50, irq51
    .quad irq52, irq53, irq54, irq55
    .quad irq56, irq57, irq58, irq59
    .quad irq60, irq61, irq62, irq63
    .quad irq64, irq65, irq66, irq67
    .quad irq68, irq69, irq70, irq71
    .quad irq72, irq73, irq74, irq75
    .quad irq76, irq77, irq78, irq79
.size irq_stub_table, . - irq_stub_table

#ifdef ISR_NATIVE_FRAME_TRACE
/*
 * 诊断用: isr_common 入口处保存的 **CPU 原生帧** 原始拷贝 (task-77 测量 A)。
 * 只读代码段放不下可写数据 ⇒ 放 .bss。C 侧 (pf.c) 用 extern 声明并打印。
 * 单核 (本阶段 -smp 1) ⇒ 不需要每 CPU 一份; 但**必须**只在 ISR 入口写、C 侧只读,
 * 这样它才是"进入 C 之前"的快照。
 */
.section .bss
.align 8
.global g_isr_native_rip
g_isr_native_rip:
    .skip 8
.global g_isr_native_cs
g_isr_native_cs:
    .skip 8
.global g_isr_native_rflags
g_isr_native_rflags:
    .skip 8
.global g_isr_native_error
g_isr_native_error:
    .skip 8
#endif

/* 声明不需要可执行栈, 避免 ld 产生 RWX 段 */
.section .note.GNU-stack, "", @progbits
