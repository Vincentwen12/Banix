#ifndef BANIX_KERNEL_WAITQUEUE_H
#define BANIX_KERNEL_WAITQUEUE_H

#include <stdint.h>
#include <kernel/spinlock.h>

/*
 * ============================ 等待队列 (阶段 2) ============================
 *
 * 组成: struct wait_queue (一把自己的自旋锁 + 双向链表头) + struct wait_node
 * (由**等待者自己在栈上分配**, 无需堆, 也不分配任何内存)。
 *
 * -------------------- 诚实说明: 阶段 2 没有调度器 --------------------
 * 真正的"阻塞/唤醒"需要一个调度器, 而阶段 2 还没有。所以这里的阻塞是**间接**
 * 实现的:
 *   - 等待者在链表上登记一个节点后, 循环执行 sched_block_hook() 注册的阻塞体;
 *   - **默认阻塞体** = 开中断 + hlt 空转, 每轮醒来后重新检查条件 (协议 §5.6 的
 *     "hlt 轮询"做法)。hlt 必须有 IF=1 才可能被中断唤醒;
 *   - 阶段 3 只需调用 sched_block_hook(real_scheduler_block) 注册真正的调度阻塞
 *     实现 (让出 CPU、把任务置为可唤醒态), **调用方一行都不用改**。
 *   - 代价必须说清楚: 默认实现下等待者是"占着 CPU 空转"的, 单核上如果它等的
 *     条件只能由另一个任务满足 → 那个任务永远没机会跑 → 会一直等到超时。
 *     所以阶段 2 的等待语义仅在"条件由中断/ISR 侧满足"时是可靠的 (这正是
 *     IPC 与设备驱动在阶段 2 的用法); 无超时的无限等待在阶段 2 有风险, 请优先
 *     带 timeout_ticks 调用。
 *
 * 时间基准: 超时以 **tick** 计 (timer.c 的 timer_ticks()), 所以超时判定依赖
 * 定时器中断在跑。timer_ticks() 由第二波的 src/kernel/arch/x86_64/timer.c 提供,
 * 本模块**刻意不 include timer.h**, 只用前置声明, 从而与第二波的模块完全解耦
 * (编译期不需要 timer.h 存在; 链接期由 timer.c 提供该符号)。
 *
 * ---------------------------- 调用约束 ----------------------------
 *   - 调用 wait_event_timeout 前**必须释放所有自旋锁** (它可能长期阻塞, 且内部
 *     会打开中断)。
 *   - 不要在中断上下文里调用它 (中断上下文不允许阻塞)。默认阻塞体在进入时记录
 *     IF, 结束时恢复; 若进入时 IF=0 (例如从异常路径调用), hlt 会被"开中断再
 *     关回去"包住, 属于防御性兜底, 不代表这种调用是合法的。
 *   - 条件函数 cond 必须是**无副作用、可重复调用**的纯判定, 因为它会被反复调用
 *     (在持有/不持有任何锁的情况下都可能被调)。
 *   - 每个等待者使用自己的节点; 同一个节点不可同时挂在两个队列上。
 * =======================================================================
 */

/*
 * 等待节点。放在等待者的栈上即可 —— 所有字段归等待者自己所有。
 * 字段语义:
 *   next/prev : 双向链表链针, 由 waitqueue 的锁保护;
 *   wq        : **非 NULL 表示当前挂在某队列的链表中**; 摘链时置回 NULL
 *               (用它而不是 next==NULL 来判断"是否在链上", 因为单节点时
 *               next/prev 本来就都是 NULL);
 *   woken     : wake_all 置 1 (volatile: 等待循环里会反复读, 不能被缓存)。
 *               它只是"有人叫醒你"的提示, 权威判定始终是重新执行 cond。
 *   token     : 【阶段 3 追加, 追加在末尾以免改变既有字段偏移】等待者的不透明身份,
 *               由 wait_event_timeout 用 sched_current_token() 回填 (没有调度器时为
 *               NULL)。调度器的 wake hook 用它把"该唤醒哪个线程"找出来 —— 这样
 *               waitqueue 不需要知道 struct kthread 的任何细节。
 */
struct wait_node {
    struct wait_node  *next;
    struct wait_node  *prev;
    struct wait_queue *wq;
    volatile int       woken;
    void              *token;
};

/* 字段顺序冻结: lock 在前, head 在后 (外部代码可能按此布局/静态初始化) */
struct wait_queue {
    spinlock_t        lock;
    struct wait_node *head;
};

/* 初始化: head 清空 + 锁初始化为未持有。允许用于静态对象 (或直接零初始化)。 */
void wait_queue_init(struct wait_queue *wq);

/* 唤醒当前在该队列上登记的所有等待者 (置 woken=1)。无等待者时是空操作。
 * 摘链由等待者本人在返回前完成, 因此本函数返回后节点的内存不再被引用。 */
void wait_queue_wake_all(struct wait_queue *wq);

/*
 * 注册"阻塞原语"实现。
 *   sched_block_hook(NULL) 恢复默认实现 (开中断 hlt 空转)。
 * 阶段 3 的调度器在这里注册自己的 block; 调用方 (wait_event_timeout) 无需改动。
 * 要求: hook 必须是"尽快返回"的短函数 —— 它会被本模块在**不持有任何锁**的情况下
 * 调用; 且调用前后本模块会自行处理中断状态, hook 不必关心 IF。
 */
void sched_block_hook(void (*hook)(void));

/*
 * 等待直到 cond(ctx) 为真, 或超时。
 * 返回值: 1 = 因条件满足而返回 (含调用时条件已为真的立即返回);
 *         0 = 超时返回 (此时 cond 仍为假)。
 * timeout_ticks 语义:
 *   0            → 非阻塞: 只检查一次条件, 不登记节点、不阻塞;
 *   UINT64_MAX   → 无限等待 (没有超时; 仅靠条件满足或 wake 退出);
 *   其它值        → 最多等待这么多个 tick。
 * 条件判定在**登记节点之后**再次执行, 因此不存在丢唤醒 (lost wakeup): 无论
 * 唤醒发生在登记前还是登记后, 条件为真一定会被观察到。
 */
int wait_event_timeout(struct wait_queue *wq, int (*cond)(void *), void *ctx,
                       uint64_t timeout_ticks);

/* ==================== 阶段 3 追加: 与调度器的挂钩 (原有声明全部不变) ====================
 *
 * 阶段 3 有调度器之后, 阻塞不再是 hlt 空转, 而是**真正睡觉 (KT_SLEEPING) 并让出 CPU**。
 * 挂钩分两组, 方向相反:
 *
 *   阻塞方向 (waitqueue -> 调度器):
 *     sched_block_hook_deadline(hook) 注册带截止时间的阻塞体。wait_event_timeout 在
 *     每次要睡之前调用 hook(deadline_ticks), deadline 为 0 表示"无截止 (等条件满足)"。
 *     调度器据此把当前线程置为 KT_SLEEPING 并 schedule()。
 *     优先级: deadline hook > 老的无参 sched_block_hook > 默认 hlt 轮询。
 *     (老的无参 hook 保留给阶段 2 的用法, 一个字都没改。)
 *
 *   唤醒方向 (调度器 -> waitqueue):
 *     sched_wake_hook(hook) 注册"每个节点被唤醒时"的通知。wait_queue_wake_all() 在
 *     **持有 wq->lock** 的情况下对每个节点调用一次 hook(node); 调度器用 node->token
 *     找到线程并让它重新可运行。
 *     【约束】hook 必须短小, 且**不得反向获取 wq->lock**; 它可以取调度器锁 ——
 *     这正是冻结的锁序 "wq->lock -> g_sched_lock"。相反方向 (先调度器锁再 wq->lock)
 *     是禁止的, 所以 hook 里绝不允许 schedule()/context_switch。
 *
 * 没有调度器时 (阶段 2 的链接配置): 两组 hook 都没注册, 且 sched_current_token /
 * sched_set_wake_deadline 在 waitqueue.c 里声明为 weak (同 crashdump.c 对
 * paging_translate 的做法), 于是本模块仍能独立链接并回落到 hlt 轮询。
 * ==================================================================================== */

/*
 * 把 node 从它当前所在的队列上摘下来 (node->wq 为 NULL 时是空操作, 天然幂等)。
 *
 * 【为什么必须导出】wait_node 是等待者**自己栈上**的对象 (阻塞不分配内存)。若在
 * 线程阻塞期间终止它, 它的内核栈会被 join 回收, 而节点还挂在队列链表上 —— 之后任何
 * 一次 wait_queue_wake_all() 都会遍历到**已释放的栈内存** (use-after-free)。所以调度器
 * 在终止一个 blocked_on != NULL 的线程时, 必须先用本函数摘链。
 *
 * 内部只取 wq->lock, **不**取 g_sched_lock —— 保持 "wq->lock -> g_sched_lock" 单向锁序。
 */
void wait_queue_unlink(struct wait_node *node);

/* 注册带截止时间的阻塞体 (阶段 3 调度器用); 传 NULL 取消。见上面的方向说明。 */
void sched_block_hook_deadline(void (*hook)(uint64_t deadline_ticks));

/* 注册"节点被唤醒"的通知 (阶段 3 调度器用); 传 NULL 取消。见上面的约束。 */
void sched_wake_hook(void (*hook)(struct wait_node *node));

#endif /* BANIX_KERNEL_WAITQUEUE_H */
