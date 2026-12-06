/*
 * Banix — 信号雏形 (阶段 3)
 *
 * 实现见 include/kernel/signal.h (默认动作表、边界语义、锁约束都在那里)。
 * 本文件只做四件事: 参数校验 -> 查默认动作 -> 交给调度器的原子投递 -> 读/清自己位图。
 *
 * 【为什么 signal_send 只调 sched_signal_send 这一个服务】
 * 调度器内部服务有两个版本:
 *     int sched_signal_send(uint32_t tid, uint32_t sig, int default_term);   <- 原子版, 用这个
 *     int sched_signal_pending(struct kthread *t, uint32_t sig, int default_term);
 * 若把前者拆成 sched_find_by_id() + sched_signal_pending() 两步, 两次取锁之间目标
 * 可能已经退出并被 kthread_join() 回收 (TCB 被 kfree), 第二次解引用就是 use-after-free,
 * 而且那块内存还可能被新线程重新分配 —— 于是信号静默投递给了一个无关线程。
 * sched_signal_send() 把"按 tid 查找"与"置位/唤醒"放进同一个 g_sched_lock 临界区,
 * 从结构上消除了这个窗口。指针版的 sched_signal_pending() 只用于 sched_current()
 * 返回的自己 (自己正在跑, 指针必然有效)。
 *
 * 【为什么本文件不注册 tick 钩子】
 * timer 只有一个 tick 钩子槽位, 已被 sched_init() 的 timer_set_tick_hook(sched_tick)
 * 占用。再注册一次会把调度器的唤醒/抢占钩子覆盖掉 —— 超时唤醒与抢占会一起失效。
 * 信号不需要自己的 tick 钩子: 唤醒目标走 sched_signal_send() 的运行队列入队。
 *
 * 【锁与上下文】
 *   本文件自己不取任何锁。signal_send() 的互斥全部由 sched_signal_send() 的
 *   spin_lock_irqsave 提供, 所以可以从 ISR 上下文调用。
 *   【禁止】在 panic / 崩溃转储路径调用本文件任何接口 (会取调度器锁, 见 signal.h)。
 */

#include <kernel/signal.h>
#include <kernel/io.h>
#include <kernel/sched.h>

#include <banix/error.h>

/* 调度器内部服务 (不写进冻结的 sched.h; 见 sched.c 文末的说明)。 */
extern int sched_signal_send(uint32_t tid, uint32_t sig, int default_term);
extern int sched_signal_pending(struct kthread *t, uint32_t sig, int default_term);

static int sig_is_valid(uint32_t sig)
{
    return sig != 0u && sig < BANIX_NSIG;
}

/*
 * 默认动作: 1 = 终止 (由 schedule() 的检查点执行), 0 = 忽略。
 * 唯一实现"默认动作表"的地方 —— 非法信号不会走到这里 (调用方已校验)。
 *
 * 【为什么 SIGFPE 必须在表里】idt.c 把 #XM(SIMD 浮点异常) 按 Linux 语义投成 SIGFPE。
 * 它若不在表里 (落进 default => 0 = 忽略), #XM 就变成"被忽略、线程继续跑" —— 比
 * 投 SIGSEGV 还弱, 而且退出码也不对。补上之后 idt.c 那边"再置一次 SIGSEGV 位"的
 * 过渡兜底已删除: 位图里只有 bit 8, sched.c 用 __builtin_ctz 取最低位 => 8 =>
 * 退出码 128+8 = 136 (Linux 的 SIGFPE 码) ✓
 */
static int sig_default_term(uint32_t sig)
{
    switch (sig) {
    case BANIX_SIGHUP:
    case BANIX_SIGKILL:
    case BANIX_SIGSEGV:
    case BANIX_SIGFPE:      /* #XM(19) -> SIGFPE: 终止型 (与 Linux 默认动作一致) */
    case BANIX_SIGTERM:
        return 1;
    default:
        return 0;   /* 含 SIGCHLD: 只置 pending_signals, 等线程自己消费 */
    }
}

int signal_send(uint32_t tid, uint32_t sig)
{
    /*
     * 先挡掉两个哨兵 id, 再校验信号。两个检查都在取锁之前完成: 非法调用
     * 连调度器锁都不会碰 (对 ISR 调用者友好, 也便于单元测试断言"没进临界区")。
     */
    if (tid == KTHREAD_ID_IDLE || tid == KTHREAD_ID_INVALID)
        return BANIX_ENOENT;

    if (!sig_is_valid(sig))
        return BANIX_EINVAL;

    /*
     * 一次调用完成: 按 tid 找目标 + 置 pending_signals + (终止型) 置
     * pending_default_term + 目标在睡则置 KT_RUNNABLE 并尾插运行队列。
     * 不认识 / 已被回收的 tid 由它返回 BANIX_ENOENT (负值宏; 查找与置位同临界区,
     * 无 UAF 窗口)。注意比较时用宏本身, 不要写 -BANIX_ENOENT (那是 +2)。
     */
    return sched_signal_send(tid, sig, sig_default_term(sig));
}

int signal_send_current(uint32_t sig)
{
    if (!sig_is_valid(sig))
        return BANIX_EINVAL;

    struct kthread *me = sched_current();
    if (me == NULL)
        return BANIX_ENOENT;    /* 还没有线程上下文 (sched_init 之前) */

    return sched_signal_pending(me, sig, sig_default_term(sig));
}

uint32_t signal_pending(void)
{
    struct kthread *me = sched_current();
    if (me == NULL)
        return 0u;

    /*
     * 只读自己的位图。关中断的窗口只有一条 32 位读: 它与"ISR 里给自己置位"
     * 互斥, 于是不会读到半更新的快照。不取调度器锁 (线程自己轮询用, 必须轻)。
     */
    uint64_t flags = intr_save();
    uint32_t bits = me->pending_signals;
    intr_restore(flags);
    return bits;
}

int signal_consume(uint32_t sig)
{
    /* 非法信号永远"没被置位": 返回 0 而不是错误码 (本接口没有错误返回通道) */
    if (!sig_is_valid(sig))
        return 0;

    struct kthread *me = sched_current();
    if (me == NULL)
        return 0;

    uint32_t mask = 1u << sig;
    int taken;

    uint64_t flags = intr_save();
    taken = (me->pending_signals & mask) != 0u;
    if (taken) {
        me->pending_signals &= ~mask;

        /*
         * 默认终止位必须一起清。否则会出现这种自相矛盾的状态: consume() 返回 1
         * (告诉调用方"信号已取走处理"), 而 schedule() 的检查点仍看到
         * pending_default_term 上的这一位, 转头就把本线程终止 —— 消费者刚说
         * 处理完了, 却还是死了。清掉它, "取走"才真正等于"默认动作不再发生"。
         */
        me->pending_default_term &= ~mask;
    }
    intr_restore(flags);

    return taken;
}
