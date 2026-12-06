#ifndef BANIX_KERNEL_EXTABLE_H
#define BANIX_KERNEL_EXTABLE_H

/*
 * ============================ 异常表 / fixup (阶段 7) ============================
 *
 * 解决一个具体问题: 内核在**用户态指针**上做访存时, 指针可能在"校验通过之后、
 * 真正读取之前"变得不可用 (另一个线程 unmap 了那一页, 或者按需分页/将来的 COW
 * 让页表变了)。此时 CPU 会以**内核态**身份触发 #PF —— 若直接 panic, 一个用户程序
 * 传进来的坏指针就能把内核打死。
 *
 * 做法 (沿用 Linux 的 __ex_table 思路):
 *   - 汇编里为**每一条可能故障的访存指令**登记一条 8 字节记录, 声明"若这一条
 *     出错, 跳到那个恢复地址继续";
 *   - 所有记录收集到 .ex_table 段 (linker.ld 用 __ex_table_start/__ex_table_end 框住);
 *   - 缺页处理函数在决定 panic 之前**先查这张表**: 命中就把 r->rip 改到恢复地址,
 *     于是拷贝函数正常返回 -BANIX_EFAULT, 内核毫发无损。
 *
 * --------------------------------- 记录格式 ---------------------------------
 * 两个 **int32 相对偏移, 都相对本记录的地址**:
 *     struct extable_entry e;   -- 8 字节, 用 _Static_assert 钉住
 *     fault_addr = (uint64_t)(uintptr_t)&e + e.fault_off;
 *     fixup_addr = (uint64_t)(uintptr_t)&e + e.fixup_off;
 * 用相对量而不是绝对地址, 是为了让这张表在**任何加载基址**下都成立 (内核被链接在
 * 0xffffffff80000000, 偏移远在 int32 范围内)。
 *
 * 【登记时两个偏移都必须相对记录起点】—— 汇编宏里用同一个数字标签当基点, 两个
 * .long 都减去它。若第二条写成"相对自己的地址", 解析出来会差 4 字节, 结果是
 * **永远不命中** (而症状是"缺页仍然 panic", 很难看出是算术错的)。构建时的
 * 一致性自检见 extable_check()。
 *
 * --------------------------------- 两种语言都要用 ---------------------------
 * 本头文件**同时**给 C (extable.c / pf.c) 与汇编 (.S, 走 cpp) 使用, 所以:
 *   - `__ASSEMBLER__` 分支里**只有** BANIX_EXTABLE 宏 (外加它的说明);
 *   - C 的部分 (stdint、结构体、函数原型) 全在 `#else` 里。
 * 这样 `.S` 可以放心 `#include <kernel/extable.h>` 拿到**唯一**一份宏定义。
 * 【不要在两处各写一份宏】—— 一份能 include 的宏是可验证的; 两份拷贝会漂移,
 * 而漂移的症状正是上面那条"永远不命中"。
 */

#ifdef __ASSEMBLER__

/*
 * 在 .ex_table 里登记一条: 若 \fault 处的访存缺页, 跳到 \fixup 继续。
 * 两个偏移都相对**本条目的地址** (8 字节一条), 与 extable.c 的解析一致。
 *
 * 用法 (GAS, .S 文件里; .S 走 cpp, 所以 C 风格注释合法):
 *
 *     1:  movb (%rsi), %al            -- 可能故障的访存
 *         ...
 *         BANIX_EXTABLE 1b, 9f        -- 1b 出错则跳到 9f
 *         ...
 *     9:  movq $-8, %rax              -- 恢复点: 返回 -BANIX_EFAULT (=-8)
 *         ret
 *
 * 【块注释不能嵌套 —— 这条坑在本仓库被踩过两次】
 *   别再在块注释里写"斜杠星号 ... 星号斜杠"形式的行内注释: 内层的结束符会把外层
 *   **提前终结**, 剩下的文字被当成代码。症状是 C 的 `stray '\xxx' in program`
 *   或汇编的 `junk at end of line, first unrecognized character is '*'` ——
 *   错误位置会指向注释中间, 看起来毫不相关。
 *
 * 恢复地址所在的代码必须**不依赖**故障指令之后的部分完成的副作用 (寄存器的部分
 * 写回是允许的, 因为调用方只看返回值)。
 */
.macro BANIX_EXTABLE fault, fixup
    .pushsection .ex_table, "a", @progbits
    .balign 8
9990:
    .long \fault - 9990b
    .long \fixup - 9990b
    .popsection
.endm

#else /* !__ASSEMBLER__ */

#include <stdint.h>

struct extable_entry {
    int32_t fault_off;    /* 相对本记录: 出错的访存指令地址 */
    int32_t fixup_off;    /* 相对本记录: 恢复地址 */
};

_Static_assert(sizeof(struct extable_entry) == 8, "extable 记录必须是 8 字节 (汇编按 8 字节发射)");

/*
 * 查表: 若 fault_rip 命中某条记录, 成功返回 0 并把恢复地址写进 *fixup_out;
 * 未命中返回 -BANIX_ENOENT (调用方据此决定 panic 还是 SIGSEGV)。
 * **不取任何锁、不分配内存**: 它会在缺页处理函数 (ISR 上下文) 里被调用。
 */
int extable_lookup(uint64_t fault_rip, uint64_t *fixup_out);

/*
 * 启动自检: 逐条验证记录自身的一致性 (两个偏移都落在合理范围、fault/fixup 地址
 * 都在内核镜像跨度内、条目数非零)。**在 kmain 里 intr_enable() 之前调用一次**;
 * 任何一条不合规就 panic —— 一张错位的 fixup 表比没有表更危险 (它会让内核
 * 在错误的地址上继续执行)。
 *
 * 返回登记的条目数 (供启动日志打印; > 0 是"至少有一条 fixup 真的可用"的证据)。
 * 表为空时**不 panic**, 打印告警并返回 0 (阶段性: asm 未落盘时表是空的)。
 */
uint32_t extable_check(void);

/* 诊断: 当前登记的条目数 (无锁只读, 崩溃转储/自测可用)。 */
uint32_t extable_count(void);

#endif /* __ASSEMBLER__ */

#endif /* BANIX_KERNEL_EXTABLE_H */
