/*
 * Banix 等待队列实现 (阶段 2 建立, 阶段 3 接入调度器)。
 *
 * 结构: 双向链表 + 每个队列一把自旋锁 (irqsave 变体 —— 唤醒方可能来自中断上下文,
 * 例如定时器 tick、设备 ISR, 见 waitqueue.h 的规则说明)。
 *
 * 阻塞策略:
 *   阶段 2 (无调度器): 默认阻塞体 = "开中断 + hlt 空转", 醒来后重新检查条件。
 *   阶段 3 (有调度器): 调度器通过 sched_block_hook_deadline() 注册真正的阻塞体 ——
 *     线程置为 KT_SLEEPING 并 schedule() 让出 CPU; 唤醒靠 wait_queue_wake_all() 里的
 *     sched_wake_hook 回调 (调度器据此把线程重新入队)。三级回退:
 *       deadline hook -> 老的无参 sched_block_hook -> 默认 hlt 轮询。
 *
 * 无丢唤醒 (lost wakeup) 的保证: 节点**先**入链, **后**判定条件。于是无论
 * wake_all/条件变化发生在本线程检查之前还是之后, 条件为真都会被观察到; wake_all
 * 只置 woken 标志而不摘链, 摘链由等待者自己完成。
 *
 * UAF 防线 (阶段 3 追加): 节点在等待者**自己栈上**。若线程在阻塞期间被终止, 它的栈
 * 会被 join 回收, 而节点可能还挂在链表上 —— 之后 wake_all 遍历它就是读已释放内存。
 * 所以: (a) 阻塞期间用 sched_current()->blocked_on 登记节点, 调度器终止线程前必须
 * wait_queue_unlink() 摘链; (b) 等待者自己在返回前也一定摘链 (幂等)。
 */

#include <stddef.h>

#include <kernel/waitqueue.h>
#include <kernel/sched.h>
#include <kernel/io.h>

/*
 * 时间基准。**刻意不 include timer.h**: timer.h 由第二波的 arch-int 交付,
 * 本模块要与第二波完全解耦 (编译期不需要该头文件存在)。
 * 链接期由 src/kernel/arch/x86_64/timer.c 提供该符号。
 */
extern uint64_t timer_ticks(void);

/*
 * 调度器提供的三个符号, 声明为 **weak**: 没有调度器时 (阶段 2 的链接配置)
 * 引用解析为 0, 运行时用 NULL 检查兜住, 本模块仍能独立链接。同 crashdump.c 对
 * paging_translate 的做法。
 *
 * 注意顺序: kernel/sched.h 已经给出强声明, 这里的 weak 声明只是把**引用**标记为弱
 * (GCC 允许, 属性合并)。nm 上表现为小写 w。
 *
 * 硬化门禁 (-Werror) 收口: 正因为 sched.h 也有声明, 这三行会被 -Wredundant-decls 判成
 * "重复声明"。**它们不是冗余**: 删掉就把弱属性丢了, "只链接 waitqueue 的宿主 harness"
 * 立刻从"走退路"变成 undefined reference。所以就地抑制这一条, 原因留在这里 ——
 * 门禁对其它文件照旧有效, 没有为了让谁变绿而放宽。
 */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wredundant-decls"
extern struct kthread *sched_current(void) __attribute__((weak));
extern void *sched_current_token(void) __attribute__((weak));
extern void sched_set_wake_deadline(uint64_t tick) __attribute__((weak));
#pragma GCC diagnostic pop

/* 已注册的阻塞体; NULL = 用默认实现 */
static void (*g_block_hook)(void) = NULL;

/* 阶段 3: 带截止时间的阻塞体 (调度器注册), 优先级高于 g_block_hook */
static void (*g_block_deadline_hook)(uint64_t) = NULL;

/* 阶段 3: 节点被唤醒时的通知 (调度器注册) */
static void (*g_wake_hook)(struct wait_node *) = NULL;


/*
 * 默认阻塞体: 开中断 + hlt 空转。
 *   hlt 只有在 IF=1 时才可能被外部中断唤醒, 所以要先把中断打开; 而调用方进入
 *   等待时的中断状态必须被保留 (可能是在 IF=0 的上下文里调用的兜底情形), 因此
 *   这里记录并在返回前恢复 IF。hlt 是特权指令, 但本函数只在 ring0 执行。
 *   注意: 唤醒后中断处理函数已经返回, 我们只是"巡游一圈"再回主循环重新判定条件。
 */
static void wait_default_block(void)
{
    int was_enabled = intr_enabled();

    intr_enable();
    cpu_halt();                 /* 睡到下一个中断 (tick 或设备中断) 到来 */
    if (!was_enabled)
        intr_disable();         /* 精确还原进入前的中断状态 */
}

/* 取当前的阻塞体: 三级回退 —— deadline hook > 无参 hook > 默认 hlt 轮询 */
static void wait_do_block(uint64_t deadline)
{
    if (g_block_deadline_hook != NULL) {
        g_block_deadline_hook(deadline);
        return;
    }
    if (g_block_hook != NULL) {
        g_block_hook();
        return;
    }
    wait_default_block();
}

static void wait_node_push(struct wait_queue *wq, struct wait_node *node)
{
    uint64_t flags = spin_lock_irqsave(&wq->lock);

    node->woken = 0;
    node->wq    = wq;
    node->prev  = NULL;
    node->next  = wq->head;
    if (wq->head != NULL)
        wq->head->prev = node;
    wq->head = node;            /* 头插: O(1); 唤醒顺序不做 FIFO 保证 */

    spin_unlock_irqrestore(&wq->lock, flags);
}

/* 摘链。用 node->wq 是否为 NULL 判断"是否还在链上", 天然幂等。
   阶段 3 起这就是导出的 wait_queue_unlink(): 调度器终止阻塞线程时也用它。 */
void wait_queue_unlink(struct wait_node *node)
{
    if (node == NULL)
        return;

    struct wait_queue *wq = node->wq;
    if (wq == NULL)
        return;                     /* 已不在任何队列上 */

    uint64_t flags = spin_lock_irqsave(&wq->lock);

    /* 取锁后重新确认: 期间可能已被等待者/调度器摘掉 */
    if (node->wq == wq) {
        if (node->prev != NULL)
            node->prev->next = node->next;
        else
            wq->head = node->next;  /* 自己是头结点 */
        if (node->next != NULL)
            node->next->prev = node->prev;

        node->prev = NULL;
        node->next = NULL;
        node->wq   = NULL;          /* 标记: 已不在任何链表上 (此后唤醒方不会再碰它) */
    }

    spin_unlock_irqrestore(&wq->lock, flags);
}

void wait_queue_init(struct wait_queue *wq)
{
    if (wq == NULL)
        return;

    wq->head = NULL;
    spin_lock_init(&wq->lock);
}

void wait_queue_wake_all(struct wait_queue *wq)
{
    if (wq == NULL)
        return;

    uint64_t flags = spin_lock_irqsave(&wq->lock);

    /*
     * 只置标志, 不摘链: 摘链由等待者自己在返回前完成 (避免碰它栈上的内存)。
     * 阶段 3: 每个节点调用一次调度器的 wake hook (用 node->token 找到线程并重新入队)。
     *   - hook 在**持有 wq->lock** 时被调用, 因此它必须短小且不得反向取 wq->lock;
     *     它可以取 g_sched_lock —— 这正是冻结的锁序 wq->lock -> g_sched_lock。
     *   - hook 里绝不允许 schedule()/context_switch (那会带着锁切栈)。
     *   - 这里 IF 已关 (irqsave), 所以整个遍历期间节点不可能被等待者摘走。
     */
    for (struct wait_node *node = wq->head; node != NULL; node = node->next) {
        node->woken = 1;
        if (g_wake_hook != NULL)
            g_wake_hook(node);
    }

    spin_unlock_irqrestore(&wq->lock, flags);
}

void sched_block_hook(void (*hook)(void))
{
    g_block_hook = hook;        /* hook == NULL 表示恢复默认 hlt 实现 */
}

void sched_block_hook_deadline(void (*hook)(uint64_t deadline_ticks))
{
    g_block_deadline_hook = hook;   /* NULL = 退回无参 hook / hlt 轮询 */
}

void sched_wake_hook(void (*hook)(struct wait_node *node))
{
    g_wake_hook = hook;             /* NULL = 只置 woken, 不做调度动作 */
}

int wait_event_timeout(struct wait_queue *wq, int (*cond)(void *), void *ctx,
                       uint64_t timeout_ticks)
{
    /* 条件函数缺失属于调用错误: 立即返回, 不阻塞 (防呆) */
    if (cond == NULL)
        return 1;

    /* 快路径: 条件已经成立, 连节点都不用登记 */
    if (cond(ctx))
        return 1;

    /* 非阻塞语义 (timeout_ticks == 0): 只检查这一次 */
    if (timeout_ticks == 0u || wq == NULL)
        return 0;

    struct wait_node node;
    node.next  = NULL;
    node.prev  = NULL;
    node.wq    = NULL;
    node.woken = 0;
    node.token = NULL;

    uint64_t start = timer_ticks();

    /*
     * 阶段 3: 回填"等待者身份"与睡眠截止时间, 两者都是 weak 引用 ——
     * 没有调度器时函数指针为 NULL, 直接跳过 (阶段 2 的链接配置)。
     *   0 = 无截止 (timeout_ticks == UINT64_MAX 的无限等待) —— 与 sched.h 的
     *   wake_deadline 约定一致, 刻意不做 start + UINT64_MAX 的回绕加法。
     */
    uint64_t deadline = 0;
    if (timeout_ticks != UINT64_MAX)
        deadline = start + timeout_ticks;

    struct kthread *me = NULL;
    if (sched_current != NULL)
        me = sched_current();
    if (me != NULL)
        node.token = (sched_current_token != NULL) ? sched_current_token() : (void *)me;
    if (sched_set_wake_deadline != NULL)
        sched_set_wake_deadline(deadline);

    /*
     * 先入链, 再进循环判定条件 —— 顺序不能反, 否则检查与入链之间到来的唤醒/条件
     * 变化会丢失 (lost wakeup)。
     */
    wait_node_push(wq, &node);

    /*
     * UAF 防线: **登记之后、阻塞之前**把节点记到自己 TCB 上。
     * 这样调度器终止本线程时能先 wait_queue_unlink(&node) 再回收栈; 否则队列里会留下
     * 指向已回收栈的悬垂节点, 之后 wake_all 遍历它就是读已释放内存。
     */
    if (me != NULL)
        me->blocked_on = &node;

    int satisfied = 0;
    for (;;) {
        /* 条件优先于 woken 检查: 即使唤醒与条件变化交错, 真条件也会被采信 */
        if (cond(ctx)) {
            satisfied = 1;
            break;
        }
        if (node.woken)             /* 被 wake_all 叫醒, 但条件还不成立 → 继续等 */
            node.woken = 0;
        if (timeout_ticks != UINT64_MAX) {
            /* 用无符号回绕安全的有符号差比较: (int64_t)(now - deadline) >= 0 表示已到期 */
            if ((int64_t)(timer_ticks() - deadline) >= 0)
                break;
        }
        /* 阻塞: 有调度器时 deadline hook 会让本线程 KT_SLEEPING 并让出 CPU */
        wait_do_block(deadline);
    }

    /* 摘链必须在返回前完成: 节点在栈上, 返回后栈帧随时可能被覆盖 (幂等) */
    wait_queue_unlink(&node);
    if (me != NULL)
        me->blocked_on = NULL;

    return satisfied;
}
