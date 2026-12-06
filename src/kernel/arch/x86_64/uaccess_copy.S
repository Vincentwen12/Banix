/* Banix — 用户内存访问的汇编快路径 + __ex_table fixup (x86_64, 阶段 7)
 *
 * long uaccess_copy_asm(void *dst, const void *usrc, size_t n);       -- 返回 0 / -EFAULT
 * long uaccess_copy_str_asm(char *dst, const char *usrc, size_t max); -- 返回 长度 / -EFAULT / -EINVAL
 *
 * 调用方是 src/kernel/syscall/uaccess.c 的 C 版 (copy_from_user / copy_str_from_user)。
 * **本文件不做任何页表查询**: 起始地址 (str 版还有逐页推进) 的合法性由 C 侧校验完成,
 * 这里只负责"拷贝 + 万一还是缺页就走 fixup 返回错误码, 不让内核 panic"。
 * 这一步补上的正是 uaccess.c 文件头里那条"诚实标注": 原来"校验通过 -> 解引用"之间
 * 页表仍可能变 (另一个线程 unmap / COW / 换出), 那一下缺页会把内核打死。
 *
 * ---------------------------------- fixup 的地址算术 ----------------------------------
 * `include/kernel/extable.h` 的记录是**两个 int32 相对偏移, 都相对记录起点**:
 *     fault_addr = (uint64_t)&entry + entry.fault_off;
 *     fixup_addr = (uint64_t)&entry + entry.fixup_off;
 * 下面宏里两个 .long 都减**同一个**数字标签 9990 (记录起点)。第二条若写成"相对它自己
 * 的地址"就会差 4 字节 —— 后果不是报错而是**永远不命中**, 症状表现为"缺页仍然 panic",
 * 极难定位。改动这个宏时请把这句话重读一遍。
 *
 * 下面用的 BANIX_EXTABLE 宏**只有一处定义**: include/kernel/extable.h 的
 * `#ifdef __ASSEMBLER__` 分支 (那个头文件的 C 部分在 `#else` 里, 所以 .S 能直接
 * include 它)。**不要在本文件里复制一份宏** —— 两份拷贝就是两份真相, 而它漂移的
 * 症状恰好是"永远不命中 -> 缺页仍然 panic", 属于最难查的一类。
 *
 * --------------------------------- 恢复点的寄存器假设 ---------------------------------
 * 恢复点只做 `movq $-8, %rax; ret`, 因此有一条硬性前提:
 *   **调用方只依赖 %rax 的返回值, 不依赖本函数保留任何 caller-saved 寄存器。**
 * 拷贝途中缺页时, %rdi/%rsi/%rcx/%rax 可能停在中间状态 (允许: SysV 里它们都是
 * caller-saved), 而**已经写进 dst 的那部分字节不回滚** —— uaccess 的契约就是
 * "确定性的部分写": 调用方必须先判返回值再用 dst。绝不假设 dst 保持不变。
 * 唯一被保留的寄存器是 %rbx/%rbp/%r12-%r15 (本函数一个都不碰)。
 */

#include <kernel/extable.h>     /* BANIX_EXTABLE: 唯一的那一份宏定义 */

/* 恢复点返回值: -BANIX_EFAULT == -8 (include/banix/error.h)。
 * 汇编里没有 C 宏 —— **直接写常量**, 不要在这里造一个像宏的东西: 本仓库的极性门禁
 * 会在源码里搜 `-BANIX_` 字样并让构建失败, 而汇编常量是最不容易被骗的写法。 */

.section .text

/* =====================================================================
 * long uaccess_copy_asm(void *dst (rdi), const void *usrc (rsi), size_t n (rdx))
 *
 * 逐 8 字节块 + 逐字节尾部。n == 0 立即成功。
 * 返回值: 0 成功; -8 (EFAULT) 一旦任何一次访存缺页 (此时 dst 可能已被写入前缀)。
 *
 * 为什么目的地址的写也登记 fixup (**必需, 不是防御性**): 本函数被用在**两个方向**上 ——
 *   copy_from_user(dst=内核, usrc=用户): 故障发生在 **load**;
 *   copy_to_user  (dst=用户, usrc=内核): 故障发生在 **store**
 * (C 侧的预校验只保证"校验那一刻"映射存在; 本函数存在的意义正是"校验之后页表又变了")。
 * 漏登记 store 那一侧, copy_to_user 在竞争路径上就会以"内核态无 fixup"进 panic ——
 * 那正是阶段 7 要消灭的现场。(bootinfo 在 task-51 里明确要求覆盖两个方向。)
 * ===================================================================== */
.global uaccess_copy_asm
.type uaccess_copy_asm, @function
uaccess_copy_asm:
    movq %rdx, %rcx                 /* rcx = 剩余字节数 */
    testq %rcx, %rcx
    jz .Lcopy_done

.Lcopy_qword:                       /* ---- 8 字节块 ---- */
    cmpq $8, %rcx
    jb .Lcopy_tail

1:  movq (%rsi), %rax               /* 可能故障: 源 (用户地址) */
    BANIX_EXTABLE 1b, 9f
2:  movq %rax, (%rdi)               /* 可能故障: 目的 (内核地址, 防御性登记) */
    BANIX_EXTABLE 2b, 9f
    addq $8, %rsi
    addq $8, %rdi
    subq $8, %rcx
    jnz .Lcopy_qword

.Lcopy_tail:                        /* ---- 0..7 字节尾部 ---- */
    testq %rcx, %rcx
    jz .Lcopy_done

3:  movb (%rsi), %al
    BANIX_EXTABLE 3b, 9f
4:  movb %al, (%rdi)
    BANIX_EXTABLE 4b, 9f
    incq %rsi
    incq %rdi
    decq %rcx
    jnz .Lcopy_tail

.Lcopy_done:
    xorl %eax, %eax                 /* 0 == BANIX_OK */
    ret

9:  movq $-8, %rax                  /* -8 == -BANIX_EFAULT */
    ret
.size uaccess_copy_asm, . - uaccess_copy_asm

/* =====================================================================
 * long uaccess_copy_str_asm(char *dst (rdi), const char *usrc (rsi), size_t max (rdx))
 *
 * 返回值 = **拷贝长度(不含 NUL)**, 这是 bootinfo (task-51 的唯一调用方) 定稿的语义:
 *   - max == 0                -> -5  (-BANIX_EINVAL)
 *   - 块内遇到 NUL            -> 已拷字节数 (0..max-1), **不含那个 NUL**
 *   - 整块 max 字节都没有 NUL -> max           (即"本块拷满")
 *   - 任一访存缺页            -> -8  (-BANIX_EFAULT)
 * 调用方靠 `< max` / `== max` 区分"遇到 NUL 了"与"这一块没结束", 从而**按页分块推进**
 * (它必须保留阶段 6 钉住的"每跨进新页才查表、且先 va & PAGE_MASK 下对齐"语义)。
 * 若成功返回 0, 调用方就只能靠"扫描 dst 找 NUL"来判断该不该继续 —— 一旦本实现没写
 * 那个 NUL, 它会把字符串后面的垃圾字节当内容一路拷到 max, **静默拷错字符串**。
 *
 * NUL 字节本身这里**照写**(调用方还会再写一次, 幂等): 写了只是省它一次写。
 * 注意长度语义与 uaccess.c 里 C 版 `copy_str_from_user` 的"返回 0"不同 —— 那不是漂移:
 * 对外(0/负)语义由 bootinfo 的 C 包装层负责, 本符号是它内部的搬运原语。
 * 起始页面的合法性由 C 侧预校验; 本函数**不做** vspace_query。
 * ===================================================================== */
.global uaccess_copy_str_asm
.type uaccess_copy_str_asm, @function
uaccess_copy_str_asm:
    testq %rdx, %rdx
    jz .Lstr_einval                 /* max == 0 -> -5 */
    xorl %r9d, %r9d                 /* r9 = 已拷贝长度 (不含 NUL) */

.Lstr_loop:
5:  movb (%rsi), %al                /* 可能故障: 源 (用户地址, 或内核地址) */
    BANIX_EXTABLE 5b, 9f
6:  movb %al, (%rdi)                /* 可能故障: 目的 (另一个方向上的用户地址) */
    BANIX_EXTABLE 6b, 9f

    testb %al, %al
    jz .Lstr_ok                     /* 遇到 NUL: 返回不含它的长度 (r9) */

    incq %rsi
    incq %rdi
    incq %r9
    decq %rdx
    jnz .Lstr_loop

    /* 整块 max 字节无 NUL: r9 == max -> 直接返回它 (调用方据此继续下一页) */
.Lstr_ok:
    movq %r9, %rax
    ret

.Lstr_einval:
    movq $-5, %rax                  /* -5 == -BANIX_EINVAL */
    ret

9:  movq $-8, %rax                  /* -8 == -BANIX_EFAULT */
    ret
.size uaccess_copy_str_asm, . - uaccess_copy_str_asm

/* 声明不需要可执行栈, 避免 ld 产生 RWX 段 */
.section .note.GNU-stack, "", @progbits
