/* Banix — 用户态进程入口 (_start)
 *
 * 内核 (arch/x86_64/user_entry.S 的 user_enter) 用 iretq 进入 Ring 3 时, %rsp
 * 指向内核为这个进程摆好的用户栈顶。栈上的内容遵循 SysV 进程入口布局:
 *
 *      %rsp + 0              : argc                     (8 字节)
 *      %rsp + 8              : argv[0]
 *      ...                   : argv[argc-1]
 *      %rsp + 8*(argc+1)     : NULL                     (argv 的终止 NULL)
 *      %rsp + 8*(argc+2)     : envp[0]
 *      ...                   : NULL                     (envp 的终止 NULL)
 *
 * 等价写法: argv = %rsp + 8, envp = argv + 8*(argc+1)。
 *
 * 阶段 4 的内核 (init_proc.c) 摆的是 argc=0 / argv={NULL} / envp={NULL}, 但
 * 阶段 6 的 SYS_spawn 会往用户栈上摆真正的 argv —— 两端是**同一个约定**。
 * 所以这里直接按最终布局实现, 阶段 6 不需要再改本文件。
 *
 * 本文件是 .S, 由 gcc -x assembler-with-cpp 预处理。它**不能** include
 * <banix/syscall.h>: 那个头会拉进 <stdint.h> 的 typedef, GAS 解析不了。
 * 因此 exit 的号位在这里硬编码, 并由 user/lib/syscall.h 里的 _Static_assert
 * 与 BANIX_SYS_exit 钉在一起 (号位一改, C 侧立刻编译失败)。
 */

.equ SYS_exit, 2

.section .text
.global _start
.type _start, @function
_start:
    /* DF: iretq 进来时 RFLAGS = 0x202 (见 user_enter.S), 所以 DF 已经是 0;
       这里再显式清一次, 因为下面的 rep stosb 依赖它。 */
    cld

    /* ---- 1) 取 argc / argv / envp (必须在动 %rsp 之前读) ---- */
    movq    (%rsp), %rax            /* argc */
    leaq    8(%rsp), %rcx           /* argv = rsp + 8 */
    leaq    8(%rcx,%rax,8), %rdx    /* envp = argv + 8*(argc+1) */

    /* 跨 BSS 清零保存: 清零会占用 rdi/rcx/rax。
       rbx/r12/r13 是 callee-saved, 我们对它们的写入对 main 是透明的。 */
    movq    %rax, %rbx
    movq    %rcx, %r12
    movq    %rdx, %r13

    /* ---- 2) 清零 .bss ----
       内核加载器已经按 p_memsz - p_filesz 清过一遍 (见 elf.c), 这里再清一次:
       代价可忽略, 而且让"BSS 全 0"不依赖加载器的实现细节。 */
    leaq    __bss_start(%rip), %rdi
    leaq    __bss_end(%rip), %rcx
    subq    %rdi, %rcx
    xorl    %eax, %eax
    rep stosb

    /* ---- 3) main(argc, argv, envp) ---- */
    movq    %rbx, %rdi
    movq    %r12, %rsi
    movq    %r13, %rdx

    /* 先对齐到 16 字节再 call: call 压入返回地址后, main 入口处 %rsp % 16 == 8,
       正是 SysV ABI 要求的函数入口状态。这样写与"内核如何摆放初始栈"无关。
       (8 页用户栈, 向下最多移动 15 字节, 不会越过栈底。) */
    andq    $-16, %rsp
    xorl    %ebp, %ebp              /* 干净的帧链终点, 便于用户态回溯 */
    call    main

    /* ---- 4) exit(main 的返回值) ----
       阶段 4 的 main 自己会调 banix_exit(0), 正常走不到这里; 这条路径是 ABI 兜底
       (也是"main 返回 int 就交给 exit"这一约定的实现, 阶段 6 的 shell 会用到)。
       号位放 %rax, code 放 %rdi, 其余参数清零 —— 与 include/banix/syscall.h 一致。 */
    movl    %eax, %edi
    movq    $SYS_exit, %rax
    xorl    %esi, %esi
    xorl    %edx, %edx
    xorl    %r10d, %r10d
    xorl    %r8d, %r8d
    xorl    %r9d, %r9d
    int     $0x80

    /* exit 不返回。真回来了就是内核契约坏了, 明确地炸掉而不是继续乱跑。 */
    ud2

.size _start, . - _start

/* 不需要可执行栈 */
.section .note.GNU-stack, "", @progbits
