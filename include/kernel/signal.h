#ifndef BANIX_KERNEL_SIGNAL_H
#define BANIX_KERNEL_SIGNAL_H

#include <stdint.h>

/*
 * ============================ 信号雏形 (阶段 3) ============================
 *
 * 范围: 只有"默认动作", 没有 sigaction / 信号掩码 / 排队语义。一个信号在
 * pending 位图里只占一位 —— 同一信号连发两次, 消费一次就清干净 (不支持排队)。
 *
 * ------------------------------- 信号编号 -------------------------------
 * 编号沿用 Linux x86-64 的常用值, 便于将来往 POSIX 层映射; 但本阶段只实现
 * 下面这张表的默认动作。
 */
#define BANIX_NSIG     32
#define BANIX_SIGHUP    1
#define BANIX_SIGKILL   9
#define BANIX_SIGSEGV  11
#define BANIX_SIGTERM  15
#define BANIX_SIGCHLD  17
/*
 * ---- B4: SIMD/浮点异常 (idt.c 的 #XM, 向量 19) ----
 *
 * Linux 对 SIMD 浮点异常投 SIGFPE(8), **不是** SIGSEGV。编号沿用 Linux 常用值。
 *
 * ✅ `sig_default_term()` (src/kernel/sched/signal.c) **已有** `case BANIX_SIGFPE:` 且
 * 归入终止型, 所以 idt.c 只投 SIGFPE 这一位就够了 —— 线程照旧终止, 退出码
 * 128+8 = **136** (sched.c 用 __builtin_ctz 取最低位 => 8)。
 *
 * 【历史】在补上那条 case 之前, idt.c 曾在投完 SIGFPE 后再置一次 SIGSEGV 位作为过渡
 * 兜底 (否则 #XM 会退化成"被忽略、线程继续跑")。那条兜底**已删除**, 别再照着旧注释
 * 加回去。
 */
#define BANIX_SIGFPE    8

/*
 * ------------------------------- 默认动作表 -------------------------------
 *   终止: SIGHUP(1) / SIGKILL(9) / SIGFPE(8) / SIGSEGV(11) / SIGTERM(15)
 *   忽略: SIGCHLD(17) 以及其余全部信号 (只置 pending_signals, 等线程自己轮询消费)
 *
 * 终止型信号在**同一个临界区内**同时置 pending_signals 与 pending_default_term
 * 两个位图, 因此"置位"与"判定默认终止"对调度器永远原子可见, 不可能被观察成拆开的一半。
 *
 * ------------------------- 终止只发生在调度边界 -------------------------
 * 【契约, 也是它可测的原因】
 *   signal_send() **不会**终止目标线程。终止由 schedule() 的确定性检查点执行:
 *   它读 pending_default_term, 把目标标成 KT_DEAD (exit_code = 128 + 信号号),
 *   并先把目标仍挂在等待队列上的节点摘掉 (否则那块"等待者自己栈上"的节点会在
 *   栈回收后变成 use-after-free)。
 *
 *   于是"发信号"与"线程真的死掉"之间必然隔着一个调度边界: 单核 + 确定性检查点,
 *   使 143 (128+15) 这个退出码、以及"被信号唤醒而不是等超时"都可以被断言。
 *
 * ------------------------------- 锁与上下文 -------------------------------
 *   signal_send() 是**唯一允许在 ISR 上下文调用**的接口: 它只走调度器的
 *   sched_signal_send() (内部 spin_lock_irqsave / 路径 B), 本文件自己不取任何锁。
 *   signal_send_current() / signal_pending() / signal_consume() 只操作
 *   sched_current() 返回的"自己"这个 TCB, 关中断时间极短。
 *
 *   【禁止】不要在 panic / 崩溃转储路径调用本文件的任何接口: 它们会取调度器锁,
 *   而崩溃时那把锁可能正被一个"死在手里"的上下文持有着 —— 调用就是永久自旋,
 *   现场全丢 (见 spinlock.h 规则 2)。诊断路径只能用无锁只读的 sched_dump() /
 *   sched_thread_count() / sched_current()。
 *
 * ------------------------------- 复杂度 -------------------------------
 *   signal_send(tid, ..) 的查找目前是**全线程链 O(N) 线性扫描**, 前提是
 *   BANIX_THREAD_MAX == 64 (见 sched.h)。要支持上百线程需要改成 hash 表
 *   (按 id 直接索引或哈希) —— 那属于调度器侧的改动, 本接口不需要变。
 */

/*
 * 给线程 tid 投递信号 sig (默认动作, 不做排队).
 *   返回 BANIX_OK (0)           成功 (已置 pending; 目标若在睡则已被唤醒入队)
 *   返回 BANIX_ENOENT ( == -2)  tid 是 KTHREAD_ID_IDLE / KTHREAD_ID_INVALID /
 *                               全线程链里不存在 (含已被 join 回收)
 *   返回 BANIX_EINVAL ( == -5)  sig == 0 或 sig >= BANIX_NSIG
 *
 * 【错误码约定, 容易看漏】返回值/比较值都用 include/banix/error.h 里的宏**本身**
 * (它们已经是负值), 例如 `if (rc != BANIX_ENOENT)`。**不要**写成 -BANIX_ENOENT ——
 * 负数宏再加一个负号等于 +2, 与全仓库的写法 (ipc/shm.c、ipc/port.c、sched.c 的
 * `return BANIX_ENOENT;`, selftest 的 IPC 段 `!= BANIX_ENOENT`) 都不一致。
 *
 * 可以从 ISR 上下文调用 (内部用 irqsave, 见上)。整次"查找 + 置位 + 唤醒"在
 * 一个临界区内完成, 因此本函数**绝不**持有跨临界区的 TCB 指针 —— 那正是
 * "投递到一个已被 join 回收的 tid"仍然稳定返回 ENOENT、而不是 use-after-free 的原因。
 *
 * tid 指向一个已退出但尚未被 join 回收的线程 (KT_DEAD) 时返回成功: 位图会被置上,
 * 但它不会再被调度到, 因此既不会处理也不会造成危害 (回收之后才返回 ENOENT)。
 */
int signal_send(uint32_t tid, uint32_t sig);

/*
 * 给当前线程自己投递信号 (无竞态: 自己不会被回收)。
 * 返回同上; 不在线程上下文 (sched_init 之前) 时返回 BANIX_ENOENT。
 */
int signal_send_current(uint32_t sig);

/*
 * 当前线程的待处理信号位图 (只读)。不在线程上下文时返回 0。
 * 线程可以协作式轮询它, 例如: if (signal_pending() & (1u << BANIX_SIGCHLD)) ...
 */
uint32_t signal_pending(void);

/*
 * 取走并清除当前线程的 sig 位。
 *   返回 1 = 之前置着, 本次已取走并清除 (pending_default_term 的同一位也一起清 ——
 *            "已取走并处理"意味着默认动作不应再发生);
 *   返回 0 = 本来就没置着 (含 sig 非法 / 不在线程上下文)。
 */
int signal_consume(uint32_t sig);

#endif /* BANIX_KERNEL_SIGNAL_H */
