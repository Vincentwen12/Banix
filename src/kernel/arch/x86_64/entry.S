/* Banix — x86_64 内核入口
 *
 * Limine 会把 rip 设为 ELF 入口点 (见 linker.ld 的 ENTRY(_start))。
 *
 * 阶段 2 起改为使用**内核自有的 BSP 栈** (linker.ld 在 .bss 里预留的 64 KiB):
 *   理由不是"Limine 的栈不能用", 而是把不确定性从关键路径上移除 —— 重建页表并
 *   切换 CR3 时, 栈必须在**新页表的映射范围内**。自有栈位于内核镜像里, 而内核
 *   镜像的映射是我们自己按 __kernel_start/__kernel_end 精确建立的, 于是"栈会不会
 *   掉到没映射的地方"这个问题根本不存在。
 *
 * 仍然保留 limine_stack_size_request(64 KiB): 阶段 3 多核启动时 AP 各自建栈要用。
 */

.section .text
.global _start
.type _start, @function
_start:
    /* 协议保证入口时 IF=0; 这里再显式关一次 */
    cli

    /* 先在 Limine 的栈上把 RSP 对齐到 16 字节 */
    andq $-16, %rsp

    /* 清零 .bss (含下面马上要用的自有栈区)。
       不依赖加载器是否清零, 且重复清零无副作用。
       方向标志 DF 由协议保证为 0, 故 rep stosb 从低到高。 */
    leaq __bss_start(%rip), %rdi
    leaq __bss_end(%rip), %rcx
    subq %rdi, %rcx
    xorl %eax, %eax
    rep stosb

    /* 切到自有 BSP 栈顶。__bsp_stack_top 由链接脚本保证 16 字节对齐,
       于是 call 压入返回地址后, kmain 入口处 RSP % 16 == 8, 符合 SysV ABI。 */
    leaq __bsp_stack_top(%rip), %rsp

    /* 清空帧指针链: 崩溃转储的 RBP 回溯会在这里干净地收敛,
       而不是一路走进 Limine 留下的无意义栈帧。 */
    xorl %ebp, %ebp

    call kmain

.Lhang:
    hlt
    jmp .Lhang

.size _start, . - _start

/* 声明不需要可执行栈, 避免 ld 产生 RWX 段 */
.section .note.GNU-stack, "", @progbits
