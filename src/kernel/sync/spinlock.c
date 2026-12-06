/*
 * Banix 自旋锁实现 (阶段 2, 单核; 但按多核正确的方式写)。
 *
 * 设计要点:
 *   - 获取 = xchg 交换成 LOCKED; x86 的 xchg 带内存操作数时**隐含 lock 语义**,
 *     所以一条指令就同时完成"读旧值 + 写新值 + 全总线原子性", 不需要手工加 lock 前缀。
 *   - 忙等 = test-and-test-and-set: 外层拿到锁才尝试交换; 内层只做普通读 + pause,
 *     避免所有等待者持续敲击缓存行 (cache line ping-pong), 也降低功耗。
 *   - 释放 = release 语义的普通 mov (x86 的 TSO 保证该写之前的访问不被重排到其后)。
 *   - 中断: irqsave 变体先 cli 再取锁, 返回进入前的 RFLAGS; irqrestore 先放锁再
 *     只按 IF 精确还原 (走 io.h 的 intr_save/intr_restore, 不用 popfq)。
 *     单核下这是"不死锁"的关键 —— 理由见 spinlock.h 的规则 1。
 */

#include <kernel/spinlock.h>
#include <kernel/io.h>

/* 用 __atomic_exchange_n 表达 xchg: 生成的指令就是 xchg (隐含 lock)。 */
static inline uint32_t spin_xchg(spinlock_t *lock, uint32_t value)
{
    return __atomic_exchange_n(&lock->v, value, __ATOMIC_ACQUIRE);
}

static inline uint32_t spin_peek(const spinlock_t *lock)
{
    return __atomic_load_n(&lock->v, __ATOMIC_RELAXED);
}

void spin_lock(spinlock_t *lock)
{
    for (;;) {
        /* 快路径: 一次 xchg 就拿到 (未锁 → 已锁) */
        if (spin_xchg(lock, SPINLOCK_LOCKED) == SPINLOCK_UNLOCKED)
            return;

        /* 慢路径: 已经被别人持有。先纯读着等 (不写缓存行), 有变化再试 xchg */
        while (spin_peek(lock) != SPINLOCK_UNLOCKED)
            cpu_relax();        /* pause: 让出流水线/超线程, 降低总线压力 */
    }
}

void spin_unlock(spinlock_t *lock)
{
    /* release: 保证临界区内的写不会被重排到解锁之后 */
    __atomic_store_n(&lock->v, SPINLOCK_UNLOCKED, __ATOMIC_RELEASE);
}

int spin_trylock(spinlock_t *lock)
{
    return spin_xchg(lock, SPINLOCK_LOCKED) == SPINLOCK_UNLOCKED ? 1 : 0;
}

uint64_t spin_lock_irqsave(spinlock_t *lock)
{
    /*
     * 顺序很重要: **先关中断再取锁**。
     * 若反过来 (先取锁再 cli), 在这两步之间到来的中断一旦去取同一把锁, 就会
     * 自旋在一个永远不释放的锁上 —— 正是规则 1 描述的单核自锁。
     * intr_save() 返回 cli 之前的完整 RFLAGS, 由调用方在 unlock 时原样交回。
     */
    uint64_t flags = intr_save();
    spin_lock(lock);
    return flags;
}

void spin_unlock_irqrestore(spinlock_t *lock, uint64_t flags)
{
    /* 先放锁再开中断: 反过来的话, 中断可能在本 CPU 仍持锁时进来又去抢它 */
    spin_unlock(lock);
    intr_restore(flags);        /* 只还原 IF (见 io.h 注释) */
}
