#ifndef BANIX_KERNEL_PF_H
#define BANIX_KERNEL_PF_H

#include <stdint.h>

#include <kernel/isr.h>     /* struct regs */

/*
 * ============================ 缺页处理 (阶段 7) ============================
 *
 * 阶段 0..6 里**任何**异常 —— 包括 #PF —— 都走 isr_dispatch 的"打印 + panic"。
 * 那对内核 bug 是对的, 对**用户程序**是错的: 用户程序解引用一个野指针、或者碰
 * 一个还没映射的 brk 页, 都是正常且**可恢复**的事件, 不该让整机停机。
 *
 * 本文件把向量 14 (#PF) 单独接管, 用一个明确的优先级顺序处理:
 *
 *   1. **fixup 优先** (无论故障发生在 ring 0 还是 ring 3):
 *      `extable_lookup(r->rip)` 命中 ⇒ 说明这是一条"允许失败的访存" (uaccess 的
 *      拷贝)。把 `r->rax` 置为 -BANIX_EFAULT、`r->rip` 改为恢复地址, **直接返回**,
 *      于是拷贝函数正常返回错误码。这条必须在最前面: 用户内存访问的故障**几乎
 *      总是**这一种, 而且它连"用户地址"都不必是有效的用户地址。
 *
 *   2. **内核态故障且无 fixup** ⇒ `panic`。`(r->cs & 3) == 0` 却缺页, 说明内核
 *      自己访问了一个没映射的地址 —— 那是内核 bug, 必须留下现场, 不能装作没事。
 *
 *   3. **用户态故障** ⇒ 交给 `vspace_fault_in(current->vspace, cr2, error)`:
 *        - 成功 ⇒ **返回**, iretq 重试那条指令 (按需分页 / 栈增长就是这条);
 *        - 不属于任何 VMA / 越权 (写只读区) ⇒ `signal_send_current(SIGSEGV)`,
 *          **也不停机**。终止发生在调度边界的确定性检查点, 于是退出码确定为
 *          `128 + 11 = 139`, 而且可以被验收断言。
 *
 *   4. 其它 (保留位 P=1 的非法 PTE 等): 用户态 -> SIGSEGV, 内核态 -> panic。
 *
 * --------------------------------- 硬性约束 ---------------------------------
 *   - **不得在用户态故障路径里 panic** (那是把用户错误升级成内核崩溃)。
 *   - **不得调用会加锁的 kprintf**: 这里是 ISR 上下文。诊断一律用 irq_diag
 *     (无锁) 并限流 —— 照 idt.c 里 g_unhandled_irq_logged 的既有做法。
 *   - `pf_handler` 会经 `vspace_fault_in` 让 pmm 分配页 (数据页 + 可能的页表页) ⇒
 *     这里对 pmm 有**原子性**要求, 不是"有没有锁"的要求。
 *
 *     ★ 当前状态 (阶段 7 实测, 见 task-57): `pmm.c` **没有任何互斥原语** ——
 *     `bitmap_mark` 是裸的 `|=`, `g_allocated_pages++` 也是裸的。所以:
 *       - ISR 里调它**不会死锁** ✓
 *       - 但**没有原子性保证** ✗: 中断若落在"挑中空闲位但还没标记"之间, ISR 会挑中
 *         **同一个位**, 而 `bitmap_mark` 幂等 ⇒ **不会报错**, 同一物理页 (可能是
 *         页表页) 会交给两个拥有者, 计数还会少计。
 *     **本函数 (pf.c) 的补页路径正是把"中断落在分配中途"变成可能的那个窗口** ——
 *     在 task-57 给 `pmm.c` 补上 `spin_lock_irqsave` 临界区之前, 这是一个**活的**
 *     竞态, 不是理论问题。
 *
 *     【为什么这条要求必须写在这里而不是只写在 pmm.c 里】: 读 `pf.h` 的人会据此
 *     判断"在 ISR 里分配页安不安全"。上一版这里写的是"pmm 的锁必须是 irqsave 变体"
 *     —— 那句话把**一个未满足的前提**描述得像已满足, 会把读的人引向错误结论。
 *     前提状态变了就改这里, 别让头文件承诺实现没做到的事。
 *   - 处理函数返回即表示"已解决": 返回后 isr_dispatch 会照常做 EOI (对向量 14
 *     是 no-op, 见 idt.c 的 irq_eoi) 与抢占检查。
 */

/*
 * 安装 #PF 处理函数 (idt_register_regs_handler(14, pf_handler)) 并清零统计。
 * 必须在 gdt_init()/idt_init() 之后、**intr_enable() 之前**调用一次 —— 和其它
 * 异常门一样, 不能留一个"中断已开但 #PF 还没接上"的窗口。
 */
void pf_init(void);

/* 向量 14 的处理函数 (见上面的优先级顺序)。 */
void pf_handler(struct regs *r);

/*
 * 统计 —— 存在的理由是**让"按需分页真的发生了"变成可断言的事实**。
 *
 * 只断言"访问成功"是弱证据: 预先全映射的实现在那个断言下同样会绿 (阶段 6 学到
 * 的"便利值掩盖维度")。断言 `faults > 0 && user_resolved > 0` 才是"确实走了缺页
 * 补页"的证据。
 */
struct pf_stats {
    uint64_t faults;         /* #PF 总次数 */
    uint64_t fixups;         /* 命中 fixup 表而被恢复 (uaccess 的故障) */
    uint64_t user_resolved;  /* 用户态故障被 vspace_fault_in 补页解决 */
    uint64_t user_segv;      /* 用户态故障被判为 SIGSEGV */
    uint64_t kernel_panic;   /* 内核态故障 -> panic (正常运行时应当恒为 0) */
};

/* 拷贝出统计快照 (无锁只读, 自测/崩溃转储可用)。out 不得为 NULL。 */
void pf_get_stats(struct pf_stats *out);

#endif /* BANIX_KERNEL_PF_H */
