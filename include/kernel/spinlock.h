#ifndef BANIX_KERNEL_SPINLOCK_H
#define BANIX_KERNEL_SPINLOCK_H

#include <stdint.h>

/*
 * ============================ 自旋锁 (阶段 2) ============================
 *
 * 实现见 src/kernel/sync/spinlock.c。获取用 xchg (隐含 lock 语义), 忙等用
 * cpu_relax() (pause), 释放是一条 release 语义的普通 mov。
 *
 * ---------------------------- 两条铁律 ----------------------------
 * 这是"单核 (SMP=1) 下也不会死锁"的全部依据, 违反任何一条都会导致整机挂在
 * 自旋里, 且没有任何输出可用于定位:
 *
 *   规则 1: 在中断上下文 (ISR / 异常处理 / 任何可能被中断打断的路径) 中获取
 *           任何锁, **必须**使用 irqsave 变体
 *               uint64_t f = spin_lock_irqsave(&lock);
 *               ...临界区...
 *               spin_unlock_irqrestore(&lock, f);
 *           原因: 单核上自旋锁不会因为别人而等待, 只会因为"自己"而等待 ——
 *           线程持有锁时被中断打断, 中断处理函数再去取同一把锁 (或任何由被
 *           打断者持有的锁), 自旋的正是被中断的上下文本身, 那把锁永远不会被
 *           释放 = 立即死锁。irqsave 变体先 cli 再取锁, 从而排除这个自锁。
 *           即使在多核上 (规则 1 的 SMP 版本) 也同样适用: irqsave 同时防住了
 *           "本 CPU 中断重入"和"跨 CPU 竞争"两个问题。
 *
 *   规则 2: panic / 崩溃转储 / 任何"已经出事了"的路径**不得获取任何锁**。
 *           理由: 崩溃时锁的状态不可信 —— 它可能正被"死在手里"的上下文持有
 *           (拿它就永远自旋), 锁所在的内存/结构也可能已经损坏。这类路径只允许
 *           使用完全无锁的输出 (串口轮询写、kvprintf 的栈缓冲格式化), 见
 *           crashdump 的实现 (nm -u 门禁要求其中不得出现 spin_lock*)。
 *
 * ---------------------------- 使用约束 ----------------------------
 *   - 自旋锁**不可重入**: 同一上下文二次获取同一把锁 = 死锁。需要重入请换设计。
 *   - 临界区必须极短: 不得在其中 hlt / 阻塞 / 调用 wait_event_timeout 之类可能
 *     睡眠的函数, 也不得等待 I/O 完成。要等就用 waitqueue, 且先释放锁。
 *   - spin_lock / spin_unlock 不改变中断状态, 只用于"确定不会被中断路径碰到"
 *     的纯数据结构 (例如只在进程上下文使用、且 ISR 从不触碰的对象)。
 *   - 锁变量必须静态零初始化 (`spinlock_t l;` 全局/静态) 或经 spin_lock_init()
 *     初始化; 0 = 未锁。不要给一个正在使用的锁重新 init。
 *   - 单核下 irqsave 变体已经足够保证互斥; spin 循环仍按多核正确实现, 以便
 *     阶段 3+ 打开 SMP 时无需改动调用方。
 * =======================================================================
 */

typedef struct { volatile uint32_t v; } spinlock_t;

#define SPINLOCK_UNLOCKED 0u
#define SPINLOCK_LOCKED   1u

/* 静态初始化: spinlock_t my_lock = SPINLOCK_INITIALIZER; */
#define SPINLOCK_INITIALIZER { SPINLOCK_UNLOCKED }

/* 动态初始化 (只允许用于尚未被任何上下文使用的锁) */
static inline void spin_lock_init(spinlock_t *lock)
{
    lock->v = SPINLOCK_UNLOCKED;
}

/* 获取锁, 忙等直到拿到 (不改变中断状态; 中断上下文请用 irqsave 变体) */
void spin_lock(spinlock_t *lock);

/* 释放锁 (不改变中断状态) */
void spin_unlock(spinlock_t *lock);

/*
 * 关本 CPU 中断 + 获取锁, 返回**进入前的 RFLAGS** (与 x86 pushfq 的值一致,
 * 即调用者拿到的原始 IF 状态)。这个返回值必须原样交给
 * spin_unlock_irqrestore, 不要自己拼一个 0 或 1: 内核里中断状态是嵌套的,
 * 只有"恢复成进入前的样子"才是正确的层叠语义。
 */
uint64_t spin_lock_irqsave(spinlock_t *lock);

/*
 * 释放锁 + 把中断状态精确还原成 irqsave 之前的 IF (只用 sti/cli 改 IF,
 * 绝不用 popfq —— 那会把 ZF/DF/IOPL 等其它标志位一起改掉, 在异常路径上致命)。
 */
void spin_unlock_irqrestore(spinlock_t *lock, uint64_t flags);

/* 尝试获取: 拿到返回 1, 已被别人持有返回 0, 绝不阻塞 */
int spin_trylock(spinlock_t *lock);

#endif /* BANIX_KERNEL_SPINLOCK_H */
