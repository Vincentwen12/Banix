/*
 * ============================ Banix 调度器核心 (阶段 3) ============================
 *
 * 策略: 单核轮转 (RR), 时间片 SCHED_QUANTUM 个 tick (100 Hz -> 50 ms)。规格见
 * include/kernel/sched.h (冻结接口)。
 *
 * ---------------------------------- 三个线程 ----------------------------------
 *   idle (id 0): sched_init 新建, 自有 16 KiB 栈。**永不在运行队列里**, 只在"队列为空"
 *                时被选中; state 恒为 KT_RUNNABLE (它正在跑也不是 KT_RUNNING —— 这是
 *                全内核唯一的例外, 见 sched.h 的状态机不变量)。
 *   boot (id 1): kmain 的上下文, TCB 静态 (.bss), 栈是 BSP 栈 (stack_owned=false)。
 *   id >= 2    : kthread_create/clone 分配 (TCB 与内核栈都来自 kheap)。
 *
 * ---------------------------------- 9 个步骤 ----------------------------------
 * schedule() 严格按下面的顺序执行 (编号与注释里的"步骤 N"一一对应):
 *   1. 把仍在 RUNNING 的 current 尾插回运行队列 (idle 除外), 并摘掉已 DEAD/SLEEPING 的
 *      残留项;
 *   2. 两阶段终止循环: 处理待"默认终止"信号的线程, 锁内标记 KT_DEAD 并取走 blocked_on,
 *      锁外 wait_queue_unlink (摘链要取 wq->lock, 不能与 g_sched_lock 反向嵌套);
 *   3. 从**运行队列**取 next (绝不扫全线程链, 否则会把 idle 捞回来);
 *   4. 队列空 -> next = idle; 若 idle->state != KT_RUNNABLE 打印 "sched: FATAL idle
 *      not runnable" 并 panic (明确失败, 绝不静默空转);
 *   5. next == current (只可能是 idle 且队列空, 或"只有一个就绪线程时的让出")
 *      -> 清 need_resched, 直接返回, 不切栈;
 *   6. 状态迁移: next 非 idle 时置 KT_RUNNING (idle 保持 KT_RUNNABLE);
 *   7. 充值时间片, g_current = next, 清 need_resched;
 *   8. **释放 g_sched_lock 之后**才 tss_set_rsp0(next 内核栈顶);
 *   9. context_switch(prev, next) —— 绝不在持锁时切栈, 否则下一个线程永远拿不到锁。
 *
 * ---------------------------------- 锁与 IF ----------------------------------
 * 路径 A (schedule / 阻塞体 / sched_yield): intr_save() 先把 IF 转 0, 之后用非 irqsave
 *   的 spin_lock/spin_unlock, 于是在"解锁 -> 调 schedule"之间不存在"IF 回到 1"的窗口。
 * 路径 B (sched_tick / sched_wake_node / 一切可能被 ISR 碰到的入口): irqsave 变体。
 * 唯一允许的锁序: wq->lock -> g_sched_lock; 绝不反向。所以:
 *   - 持 g_sched_lock 时不得调 schedule()/context_switch, 也不得调 wait_queue_unlink;
 *   - kthread_exit 先解锁再 wait_queue_wake_all;
 *   - 步骤 2 的摘链在锁外做。
 *
 * ---------------------------------- join 队列 --------------------------------
 * 全内核只用**一个静态** join 等待队列 (g_join_wq), 每个 TCB 的 join_wq 都指向它。
 * 为什么不做"每目标一个队列": 队列对象必须活得比等待者久, 而 join 者可能有两个以上。
 * 若把队列放在某个 join 者的栈上, 目标死亡时两个 join 者被同时唤醒, 胜者回收目标后
 * 返回 (它的栈帧消失), 败者的节点仍挂在那块已失效的栈上 —— 又是一个 UAF。全局静态
 * 队列 + 每个 join 者用自己的 cond 判自己那个 tid, 就没有这个问题。
 *
 * -------------------------- 已知限制: DEAD 线程的回收 --------------------------
 * **阶段 3 只有 kthread_join 会回收线程的栈与 TCB。** 没有 join 者的 DEAD 线程会被
 * 泄漏 (并被 sched_dump 列出来), 刻意不做 idle 自动回收 —— "目标在我设置 join_wq
 * 之前就死了"与"idle 回收它"之间存在竞态窗口。这是阶段 3 的已知限制。
 *
 * ------------------------- 阶段 7: fork 的栈布局约定 -------------------------
 * **这份文字与 src/kernel/arch/x86_64/fork_entry.S 的文件头必须逐字一致** ——
 * 它是 sched.c 与汇编蹦床之间唯一的数据通道, 两边任何一处偏移不同都会让子进程
 * 用垃圾现场"恢复"(而且通常不报错, 是最难查的一类)。
 *
 *   stack_top  = align_down_16(stack_base + stack_size)
 *   regs_va    = stack_top - 176        -- 176 = 11*16, 所以 regs_va 也是 16 对齐
 *                [regs_va +   0, regs_va + 160) = struct regs 副本 (rax = 0, 其余照抄父的)
 *                [regs_va + 160)               = 用户 RSP (CPU 在 ring3 中断时压的)
 *                [regs_va + 168)               = 用户 SS
 *   frame_base = regs_va - 72           -- 8 个 qword: r15,r14,r13,r12,rbx,rbp,rflags,retaddr
 *                slot[4] (rbx) = regs_va
 *                slot[6]       = 0x202 (IF=1)
 *                slot[7]       = fork_child_entry
 *   t->rsp     = frame_base
 *   => 进入 fork_child_entry 时: RSP = regs_va - 8 (即 8 mod 16), RBX = regs_va
 *
 * 三个要点:
 *   1. 为什么用 rbx 传帧地址: context_switch 从伪造帧里 popq %rbx, 所以被调度时
 *      唯一能"带值进蹦床"的就是这几个 callee-saved 槽; 用它就不必在汇编里读栈偏移。
 *   2. **进入蹦床时 RSP 必须在那份 176 字节帧的下方** (这里正好低 8 字节): 蹦床的
 *      call/后续压栈只会往下走, 绝不会碰到帧。若把帧紧贴在 stack_top 下面,
 *      call 压的返回地址会踩掉 SS/RSP 槽 —— 子进程会用垃圾用户栈恢复且不报错。
 *   3. struct regs 本身只有 160 字节 (r15..rax + vector/error_code + rip/cs/rflags);
 *      用户 RSP/SS 是 CPU 在 ring3 中断时**额外压的**, 就在结构体之后, 所以不需要
 *      改 isr.h, 只需要拷 176 字节。
 *
 * fork 的父子关系: parent_id = 创建者 id; 子线程退出 (KT_DEAD) 时唤醒父线程的
 * wait_children_wq; 子线程 reapable=false (必须由父 wait 回收, 否则父的 SYS_wait
 * 可能去动已释放的 TCB)。父先死时由 sched_orphan_children() 接手。
 * ================================================================================
 */

#include <stddef.h>
#include <stdint.h>

#include <banix/error.h>
#include <kernel/io.h>
#include <kernel/isr.h>         /* 阶段 7: struct regs (fork 的现场副本) */
#include <kernel/kheap.h>
#include <kernel/kprintf.h>
#include <kernel/kstring.h>
#include <kernel/panic.h>
#include <kernel/sched.h>
#include <kernel/spinlock.h>
#include <kernel/syscall_stack.h>   /* per-thread syscall 栈的尺寸与哨兵魔数 (单一来源) */
#include <kernel/timer.h>
#include <kernel/tss.h>
#include <kernel/vspace.h>      /* 阶段 4: vspace_switch (切 CR3) */
#include <kernel/waitqueue.h>

/* 帧契约的硬前提: switch.S 按偏移 0 读写 rsp。 */
_Static_assert(offsetof(struct kthread, rsp) == 0,
               "struct kthread.rsp 必须在偏移 0: context_switch 直接按偏移读写它");

/* linker.ld 里的 BSP 栈范围: boot 线程用的是它, stack_owned=false (退出时不得释放)。 */
extern char __bsp_stack_bottom[];
extern char __bsp_stack_top[];

#define SCHED_BOOT_NAME "boot"
#define SCHED_IDLE_NAME "idle"

/* boot 线程的 TCB: 静态分配 (.bss), 因为它的栈不在堆里, 生命周期贯穿整个内核。 */
static struct kthread g_boot_tcb;

static struct kthread *g_current;      /* 当前占用 CPU 的线程 */
static struct kthread *g_idle;         /* idle 线程 (唯一允许"跑着却 RUNNABLE"的) */
static struct kthread *g_all;          /* 全线程链 (含 boot/idle/DEAD 未回收) */
static struct kthread *g_rq_head;      /* 运行队列 (FIFO, 尾插头取 -> RR) */
static struct kthread *g_rq_tail;
static uint32_t        g_thread_count; /* TCB 还在的线程数 */
static int             g_preempt = 1;  /* 运行期抢占开关 */
static int             g_need_resched;

/* 调度器唯一的一把全局锁: 保护运行队列/全线程链/所有 TCB 的调度字段 */
static spinlock_t g_sched_lock = SPINLOCK_INITIALIZER;

/* 全局 join 等待队列 (理由见文件头). 静态零初始化即为"空队列 + 未持有锁"。 */
static struct wait_queue g_join_wq;

/* 内部的阻塞/唤醒 hook (在 sched_init 里注册给 waitqueue, 定义在下面) */
static void sched_block_current(uint64_t deadline);
static void sched_wake_node(struct wait_node *node);

/*
 * 阶段 7: fork 的汇编蹦床 (src/kernel/arch/x86_64/fork_entry.S, arch-cpu)。
 * weak: 万一 arch 层没链接进来, 解析为 0 —— kthread_create_user_forked() 那时
 * **明确失败** (KTHREAD_ID_INVALID + 一行日志), 绝不拿 0 当地址跳。
 * 栈布局约定见文件头"阶段 7: fork 的栈布局约定"(与 fork_entry.S 文件头逐字一致)。
 */
extern void fork_child_entry(void) __attribute__((weak));

/*
 * ---------------------- 诊断开关: "首次运行" 追踪 (默认关) ----------------------
 *
 * 构建时加 `-DSCHED_FIRSTRUN_TRACE=1` 打开。**默认必须是 0**: kprintf 会取自己的锁,
 * 而 schedule() 是抢占/ISR 敏感路径 —— 多写串口的构建, 其日志表就不再是验收表
 * (与本仓库 BANIX_SH_TRACE 同一纪律: 诊断输出与验收表分开)。
 *
 * 打开后, 每个线程**第一次被调度**时在串口打一行:
 *     [sched] first-run tid=<id> name=<name>
 * 判据 (阶段 7 的 task-65 用它把"整机停止前进"钉到具体一层):
 *   - 目标 tid 出现  => 它**确实被调度过** => 故障在其后的 arch 侧 (user_enter_frame/iretq);
 *   - 目标 tid 不出现 => CPU 在到达 schedule() 第 3 步之前就停了 => 锁死/自旋/三重故障。
 *
 * 实现细节: "只打一次" 用一个静态 tid 位图, 不改 struct kthread (那是冻结结构)。
 * 打印点刻意放在**释放 g_sched_lock 之后** (步骤 8), 遵守仓库锁序纪律。
 */
#ifndef SCHED_FIRSTRUN_TRACE
#define SCHED_FIRSTRUN_TRACE 0
#endif

#if SCHED_FIRSTRUN_TRACE
static uint32_t g_first_run_seen[(BANIX_THREAD_MAX / 32u) + 1u];
#endif

/*
 * 帧尺寸硬约束: struct regs (isr.h) = 20 个 qword = 160 字节:
 *   r15..r8 (8) + rbp,rdi,rsi,rdx,rcx,rbx,rax (7) + vector,error_code (2) + rip,cs,rflags (3)
 * 再加 CPU 在 ring3 中断时压的用户 RSP/SS 两个字 = 176。
 * 改了 isr.h 的 struct regs 就必须同步改这里与 fork_entry.S。
 */
_Static_assert(sizeof(struct regs) == 160, "struct regs 必须是 160 字节 (fork 帧约定)");
#define KTHREAD_FORK_FRAME_BYTES 176u

/* 阶段 4 的资源回收钩子: 实现在 src/kernel/reap.c (理由见 include/kernel/reap.h)。
 *
 * 用 **weak** 声明是分层要求, 不是可选项: 阶段 3 单独链接时该符号解析为 0, 直接跳过,
 * 于是 sched.c 不需要依赖 vspace/vfs 的上层符号 (与本仓库既有做法一致:
 * waitqueue.c weak 引 sched_current_token / sched_set_wake_deadline,
 * crashdump.c weak 引 paging_translate)。调用点只有两处:
 * kthread_join() 与 idle 回收循环 —— 也就是 reap.h 规定的"不是该死线程自己"的上下文。
 */
extern void banix_reap_thread_resources(struct kthread *t) __attribute__((weak));

/*
 * 阶段 4: 用户态着陆点 (由 arch-cpu 在 user_entry.S 提供, task-17)。
 * idt.h 里没有声明, 而且阶段 4 早期该符号可能还不存在, 所以这里也用 weak:
 *   解析为 0 时显式 panic (清晰失败), 而不是 call 0 变成随机三重故障。
 * 注意这不是"可省略"的功能 —— 真跑到用户线程时它必须已经存在。
 */
extern void user_enter(uint64_t entry, uint64_t stack_top) __attribute__((noreturn, weak));

/* 给 signal.c / crash-dump 的最小接口 (不在冻结头里, 见文末说明)。
   在这里集中声明一次, 既给本文件内部用, 也让 -Wmissing-prototypes 保持干净;
   调用方自己按这几行前置声明即可。
   注: sched_find_by_id 的原型原也在这份列表里, 但它如今已在 include/kernel/sched.h
   里 (第 242 行, 冻结头), 本地再声明一次就是 -Wredundant-decls 的**真冗余** —— 已删;
   不要照着旧注释把它加回来。 */
void sched_make_runnable(struct kthread *t);
int sched_signal_pending(struct kthread *t, uint32_t sig, int default_term);
int sched_signal_send(uint32_t tid, uint32_t sig, int default_term);

/* ------------------------------- 私有小工具 (都要求已持 g_sched_lock) ------------------------------- */

static void all_push_locked(struct kthread *t)
{
    t->all_next = g_all;
    g_all = t;
}

static void all_remove_locked(struct kthread *t)
{
    struct kthread **pp = &g_all;

    while (*pp != NULL) {
        if (*pp == t) {
            *pp = t->all_next;
            t->all_next = NULL;
            return;
        }
        pp = &(*pp)->all_next;
    }
}

static struct kthread *find_by_id_locked(uint32_t id)
{
    for (struct kthread *t = g_all; t != NULL; t = t->all_next)
        if (t->id == id)
            return t;

    return NULL;
}

static int rq_contains_locked(const struct kthread *t)
{
    for (const struct kthread *q = g_rq_head; q != NULL; q = q->rq_next)
        if (q == t)
            return 1;

    return 0;
}

/* 尾插运行队列 (幂等: 已在队列里的线程绝不重复入队 —— 重复入队会让 rq_next 成环)。
   idle 永不入队 (这是"idle 只在队列空时被选中"的实现方式)。 */
static void rq_push_tail_locked(struct kthread *t)
{
    if (t == NULL || t == g_idle || rq_contains_locked(t))
        return;

    t->rq_next = NULL;
    if (g_rq_tail != NULL)
        g_rq_tail->rq_next = t;
    else
        g_rq_head = t;
    g_rq_tail = t;
}

static void rq_remove_locked(struct kthread *t)
{
    if (t == NULL)
        return;

    struct kthread **pp = &g_rq_head;
    while (*pp != NULL) {
        if (*pp == t) {
            *pp = t->rq_next;
            if (g_rq_tail == t)
                g_rq_tail = NULL;       /* 被摘的是尾: 交给下面重扫修正 */
            t->rq_next = NULL;
            break;
        }
        pp = &(*pp)->rq_next;
    }

    /* 修尾指针 (上面为了不写两份遍历, 尾指针统一在这里重算) */
    g_rq_tail = NULL;
    for (struct kthread *q = g_rq_head; q != NULL; q = q->rq_next)
        g_rq_tail = q;
}

static struct kthread *rq_pop_head_locked(void)
{
    struct kthread *t = g_rq_head;
    if (t == NULL)
        return NULL;

    g_rq_head = t->rq_next;
    if (g_rq_head == NULL)
        g_rq_tail = NULL;
    t->rq_next = NULL;
    return t;
}

static uint32_t alloc_id_locked(void)
{
    for (uint32_t id = KTHREAD_ID_FIRST; id < KTHREAD_ID_FIRST + BANIX_THREAD_MAX; id++)
        if (find_by_id_locked(id) == NULL)
            return id;

    return KTHREAD_ID_INVALID;
}

/*
 * 伪造新线程的上下文帧 (唯一允许手工构帧的地方, 契约见 sched.h):
 *   stack_top = align_down_16(stack_base + stack_size)
 *   frame_base = stack_top - 8 - 8*8
 *   [0..5] = r15,r14,r13,r12,rbx,rbp = 0
 *   [6]    = rflags = 0x202 (IF | 保留位 1, 新线程以开中断运行)
 *   [7]    = retaddr = kthread_entry_trampoline
 * 6 次 pop + popfq + ret 共 64 字节 ⇒ 进入 trampoline 时 RSP = stack_top - 8 ≡ 8 (mod 16),
 * 与一次正常 call 的入口对齐完全一致 (SysV ABI 要求 call 前 RSP 16 字节对齐)。
 */
static void kthread_forge_frame(struct kthread *t)
{
    uint64_t stack_top = (t->stack_base + t->stack_size) & ~(uint64_t)0xfull;
    uint64_t frame = stack_top - 8u - 8u * 8u;
    uint64_t *slot = (uint64_t *)(uintptr_t)frame;

    slot[0] = 0;                        /* r15 */
    slot[1] = 0;                        /* r14 */
    slot[2] = 0;                        /* r13 */
    slot[3] = 0;                        /* r12 */
    slot[4] = 0;                        /* rbx */
    slot[5] = 0;                        /* rbp */
    slot[6] = 0x202u;                   /* rflags: IF=1 */
    slot[7] = (uint64_t)(uintptr_t)kthread_entry_trampoline;

    t->rsp = frame;
}

/*
 * fork 专用伪造帧 (契约见文件头"阶段 7: fork 的栈布局约定", 与 fork_entry.S 逐字一致):
 *   regs_va    = stack_top - 176        -- struct regs(160) + 用户 RSP/SS
 *   frame_base = regs_va - 72           -- 与 kthread_forge_frame() 同形
 *   slot[4] (rbx) = regs_va             -- 唯一数据通道: 蹦床 movq %rbx,%rdi
 *   slot[7]       = fork_child_entry
 *   t->rsp        = frame_base          -- 进蹦床时 RSP = regs_va - 8, 在帧下方
 *
 * parent_regs 指向**完整的 ring3 系统调用帧**: struct regs 之后紧跟 CPU 压的
 * 用户 RSP 与 SS。所以这里按 176 字节整份拷 —— 拷少了子进程就会用错误的用户栈恢复。
 */
static void kthread_forge_fork_frame(struct kthread *t, const struct regs *parent_regs)
{
    uint64_t stack_top = (t->stack_base + t->stack_size) & ~(uint64_t)0xfull;
    uint64_t regs_va   = stack_top - (uint64_t)KTHREAD_FORK_FRAME_BYTES;   /* 176 = 11*16 */
    uint64_t frame     = regs_va - 8u - 8u * 8u;
    uint64_t *slot     = (uint64_t *)(uintptr_t)frame;
    struct regs *child = (struct regs *)(uintptr_t)regs_va;

    memcpy((void *)(uintptr_t)regs_va, (const void *)parent_regs,
           (size_t)KTHREAD_FORK_FRAME_BYTES);

    /* fork 契约: 子进程里 fork() 返回 0 */
    child->rax = 0;

    /* vector/error_code 是 isr.S 压的, 对"恢复现场"没有意义: 清零免得后来人误读 */
    child->vector     = 0;
    child->error_code = 0;

    slot[0] = 0;                        /* r15 */
    slot[1] = 0;                        /* r14 */
    slot[2] = 0;                        /* r13 */
    slot[3] = 0;                        /* r12 */
    slot[4] = regs_va;                  /* rbx = 帧地址 (蹦床从这里取参数) */
    slot[5] = 0;                        /* rbp */
    slot[6] = 0x202u;                   /* rflags: IF=1 */
    slot[7] = (uint64_t)(uintptr_t)fork_child_entry;

    t->rsp = frame;
}

/* ------------------------- 线程资源回收 (阶段 4) ------------------------- */

/*
 * 回收一个已经 KT_DEAD、且已经从全线程链上摘掉的线程。
 *
 * 【顺序硬性】上层资源钩子 -> 内核栈 (stack_owned 时) -> TCB。
 *   钩子 (reap.c) 负责 vspace / fd 表 / 延迟删除收尾; 栈与 TCB 归 sched.c。
 * 为什么钩子必须在前: vspace_destroy 要释放根页表, 而 fd 表/sys 资源都挂在这块
 * 地址空间与进程元数据上, 先把进程级资源拆掉再放 TCB 才不会出现"指针指向已释放 TCB"。
 * 见 include/kernel/reap.h。
 *
 * 【必须在锁外调用】钩子与 kfree 都会取自己的锁 (vspace/kheap), 拿着 g_sched_lock
 * 调它们既拖长临界区, 也平白引入锁序问题。
 */
static void sched_destroy_thread(struct kthread *t)
{
    if (t == NULL)
        return;

    if (banix_reap_thread_resources != NULL)
        banix_reap_thread_resources(t);     /* 弱引用: 阶段 3/无上层模块时跳过 */

    if (t->stack_owned && t->stack_base != 0)
        kfree((void *)(uintptr_t)t->stack_base);

    
    /* A1: 与 TCB 同生命周期 —— syscall 栈与 ctx 必须**成对**释放
     * (少放一份是泄漏, 多放一份是 double free)。主内核栈 stack_base 已在上面释放,
     * 这里只管 A1 新增的那两份。 */
    if (t->syscall_stack != NULL) { kfree(t->syscall_stack); t->syscall_stack = NULL; }
    if (t->syscall_ctx   != NULL) { kfree(t->syscall_ctx);   t->syscall_ctx   = NULL; }

    kfree(t);
}

/* 每轮 idle 唤醒最多回收这么多个孤儿, 免得一次扫描把 CPU 拖住 */
#define SCHED_REAP_BATCH 4u

/*
 * idle 的孤儿回收: 只回收 **KT_DEAD && reapable** 的线程。
 *
 * 闸门语义 (阶段 3 的语义一字不变):
 *   - kthread_create / kthread_clone / kthread_create_user 建的线程 reapable=false
 *     ⇒ idle **永不**回收它们, 只有 kthread_join 回收 —— 于是"目标先死、join 者
 *     再动已释放 TCB"那个竞态依然不存在;
 *   - 阶段 4 起 SYS_spawn 的子进程 reapable=true ⇒ 父进程被信号杀死后, 孤儿线程
 *     退出即由 idle 回收, 不会永久泄漏栈与 TCB。
 *
 * 有界: 一次调用最多处理 SCHED_REAP_BATCH 个, 而且"链上找不到候选"就立刻返回,
 * 所以 idle 不会被这个扫描拖成忙等。摘链与"认领回收"都在 g_sched_lock 内完成,
 * 因此不可能与 kthread_join 重复回收同一个 TCB。
 */
static void sched_reap_orphans(void)
{
    for (uint32_t done = 0; done < SCHED_REAP_BATCH; done++) {
        struct kthread *victim = NULL;

        uint64_t f = spin_lock_irqsave(&g_sched_lock);
        for (struct kthread *t = g_all; t != NULL; t = t->all_next) {
            if (t->state == KT_DEAD && t->reapable) {
                t->joined = true;       /* 认领: 并发的 join 只会看到 ENOENT */
                all_remove_locked(t);
                if (g_thread_count > 0)
                    g_thread_count--;
                victim = t;
                break;
            }
        }
        spin_unlock_irqrestore(&g_sched_lock, f);

        if (victim == NULL)
            return;                     /* 没有孤儿了 */

        /* 锁外回收: 顺序为 钩子 -> 栈 -> TCB */
        sched_destroy_thread(victim);
    }
}

/* ---------------------------------- idle ---------------------------------- */

/*
 * idle 主体: 没有可运行线程时才会跑到这里。开中断 hlt 等下一个中断。
 *   - tick 的第 (2) 段会在"运行队列非空"时置 need_resched (与抢占开关无关),
 *     isr_dispatch 在 EOI 之后调 schedule(), 于是被唤醒的线程马上能跑;
 *   - 这里自己也查一次 need_resched, 覆盖"没有别处来调度"的情形 (belt and braces);
 *   - 每次醒来做一次**有界**的孤儿回收 (阶段 4): idle 运行在内核地址空间 (vspace
 *     == NULL), 所以调 vspace_destroy 天然安全 —— 这正是 reap.h 规定的两个回收点之一。
 * 永不睡眠、永不退出: 它是系统死掉之前的最后一道保障。
 */
static void idle_main(void *arg)
{
    (void)arg;

    for (;;) {
        intr_enable();
        cpu_halt();                 /* 睡到下一个中断 */
        intr_disable();             /* schedule() 的前提: IF=0 */

        sched_reap_orphans();       /* 有界: 最多 SCHED_REAP_BATCH 个/次 */

        if (sched_need_resched())
            schedule();
    }
}

/* -------------------------------- 初始化 -------------------------------- */

void sched_init(void)
{
    if (g_idle != NULL)
        return;                     /* 重复调用是 no-op */

    wait_queue_init(&g_join_wq);

    /*
     * 1. 把当前上下文 (kmain) 登记为 boot: 它用的是 BSP 栈, 不归我们所有。
     *    rsp 留 0, 第一次 context_switch 时会写进去。
     */
    g_boot_tcb.rsp         = 0;
    g_boot_tcb.stack_base  = (uint64_t)(uintptr_t)__bsp_stack_bottom;
    g_boot_tcb.stack_size  = (uint64_t)(uintptr_t)__bsp_stack_top -
                             (uint64_t)(uintptr_t)__bsp_stack_bottom;
    g_boot_tcb.stack_owned = false;
    g_boot_tcb.id          = KTHREAD_ID_BOOT;
    g_boot_tcb.state       = KT_RUNNING;
    g_boot_tcb.join_wq     = &g_join_wq;
    /*
     * 逐字段显式初始化, **不依赖 .bss 恰好是 0 / TCB 恰好来自 kzalloc**:
     * 阶段 5 会拿 fds 去 free, 这里留垃圾值就是野指针。
     */
    g_boot_tcb.reapable       = false;      /* boot 不归 idle 回收 */
    g_boot_tcb.fds            = NULL;
    g_boot_tcb.cwd            = NULL;
    g_boot_tcb.vspace         = NULL;       /* 内核线程: 内核地址空间 */
    g_boot_tcb.user_entry     = 0;
    g_boot_tcb.user_stack_top = 0;
    /* 阶段 7: boot 无父; 它的"等孩子"队列必须初始化 (它是唯一静态 TCB 之一) */
    g_boot_tcb.parent_id      = 0;
    wait_queue_init(&g_boot_tcb.wait_children_wq);
    strncpy(g_boot_tcb.name, SCHED_BOOT_NAME, KTHREAD_NAME_MAX);
    g_boot_tcb.name[KTHREAD_NAME_MAX - 1] = '\0';

    spin_lock(&g_sched_lock);
    g_current = &g_boot_tcb;
    all_push_locked(&g_boot_tcb);
    g_thread_count = 1;
    spin_unlock(&g_sched_lock);

    /*
     * 2. idle 线程: TCB 与 16 KiB 栈都来自 kheap (它必须活到永远, 所以从不释放)。
     *    分配失败直接 panic —— 没有 idle 就没有"队列空时还能跑"的兜底。
     */
    struct kthread *idle = kzalloc(sizeof *idle);
    void *idle_stack = kmalloc_aligned(KTHREAD_STACK_SIZE, 4096);
    if (idle == NULL || idle_stack == NULL)
        panic("sched: idle 线程分配失败 (TCB/栈)");

    idle->stack_base  = (uint64_t)(uintptr_t)idle_stack;
    idle->stack_size  = KTHREAD_STACK_SIZE;
    idle->stack_owned = true;
    idle->id          = KTHREAD_ID_IDLE;
    idle->state       = KT_RUNNABLE;    /* idle 恒为 RUNNABLE, 且永不入队 */
    idle->fn          = idle_main;
    idle->arg         = NULL;
    idle->join_wq     = &g_join_wq;
    idle->quantum_left = SCHED_QUANTUM;
    /* 同 boot: 逐字段显式初始化 (阶段 4/5 的字段绝不允许是垃圾值) */
    idle->reapable       = false;       /* idle 自己永远不归回收循环 */
    idle->fds            = NULL;
    idle->cwd            = NULL;
    idle->vspace         = NULL;        /* idle 运行在内核地址空间 */
    idle->user_entry     = 0;
    idle->user_stack_top = 0;
    /* 阶段 7: idle 无父; "等孩子"队列同样必须初始化 */
    idle->parent_id      = 0;
    wait_queue_init(&idle->wait_children_wq);
    strncpy(idle->name, SCHED_IDLE_NAME, KTHREAD_NAME_MAX);
    idle->name[KTHREAD_NAME_MAX - 1] = '\0';
    kthread_forge_frame(idle);

    spin_lock(&g_sched_lock);
    g_idle = idle;
    all_push_locked(idle);
    g_thread_count++;
    spin_unlock(&g_sched_lock);

    /*
     * 3. 注册 waitqueue 的两组挂钩:
     *    阻塞方向 (线程睡觉) 与唤醒方向 (节点被唤醒 -> 线程重新入队)。
     */
    sched_block_hook_deadline(sched_block_current);
    sched_wake_hook(sched_wake_node);

    /* 4. tick 钩子 (时间片/超时唤醒) 并打开抢占 */
    timer_set_tick_hook(sched_tick);
    sched_set_preemption(1);
}

/* -------------------------------- 查询 -------------------------------- */

struct kthread *sched_current(void)
{
    return g_current;               /* 不取锁: 任何时候调用都安全 */
}

/* 刻意无锁: 可能在持 g_sched_lock 的 FATAL 路径 / panic 路径里被调用 (见 spinlock.h 规则 2) */
uint32_t sched_thread_count(void)
{
    return g_thread_count;
}

/* --------------------------- 主动让出与阻塞 --------------------------- */

/*
 * 阻塞体 (路径 A, 由 waitqueue 的 deadline hook 调用):
 * 把当前线程置为 KT_SLEEPING 并让出 CPU, 直到被唤醒 (wake hook -> 重新入队) 或
 * 到期 (sched_tick 第 (1) 段 -> 重新入队) 后被再次调度。
 *
 * 为什么先把 IF 存起来再 cli: 调用方 (wait_event_timeout) 可能是在 IF=1 的线程上下文
 * 里调用的; 而"改状态 -> schedule()"这一段必须原子 (IF=0), 否则中断里又调 schedule()
 * 会把状态搅乱。
 */
static void sched_block_current(uint64_t deadline)
{    uint64_t f = intr_save();           /* 路径 A: IF -> 0 */
    struct kthread *me = g_current;

    spin_lock(&g_sched_lock);
    if (me != NULL && me != g_idle && me->state == KT_RUNNING) {
        me->wake_deadline = deadline;   /* 0 = 无截止 */
        me->state = KT_SLEEPING;        /* 不在队列里: 交给唤醒方/到期方重新入队 */
    }
    spin_unlock(&g_sched_lock);         /* 解锁后 IF 仍为 0, 无窗口 */

    schedule();                         /* 返回时 IF 仍为 0 */

    intr_restore(f);
}

/*
 * 唤醒一个等待节点对应的线程 (由 waitqueue 的 wake hook 调用)。
 * 调用时持有 wq->lock (锁序 wq->lock -> g_sched_lock, 允许)。
 * 只做"重新入队", 绝不 schedule() —— 在这里切栈会带着 wq->lock 走。
 */
static void sched_wake_node(struct wait_node *node)
{
    if (node == NULL || node->token == NULL)
        return;

    sched_make_runnable((struct kthread *)node->token);
}

void schedule(void)
{
    intr_disable();                     /* 进入即 CLI; 返回时 IF 仍为 0 */

    if (g_idle == NULL)                 /* sched_init 之前: 无调度可做 */
        return;

    struct kthread *prev = g_current;
    struct kthread *next = NULL;

    /* ---------------- 步骤 1: 让出者重新入队 ---------------- */
    spin_lock(&g_sched_lock);
    if (prev != NULL && prev != g_idle && prev->state == KT_RUNNING) {
        prev->state = KT_RUNNABLE;
        rq_push_tail_locked(prev);
    }
    /* 防御性摘除: DEAD/SLEEPING 的线程不属于运行队列 */
    if (prev != NULL && (prev->state == KT_DEAD || prev->state == KT_SLEEPING))
        rq_remove_locked(prev);
    spin_unlock(&g_sched_lock);

    /* ---------------- 步骤 2: 终止带"默认终止"信号的线程 ----------------
     * 分两阶段: 锁内只标记 KT_DEAD 并把 blocked_on 取走, 锁外才摘链 ——
     * 摘链要取 wq->lock, 而在 g_sched_lock 内取 wq->lock 会反转锁序。
     * 一次只处理一个候选 (外层 for 循环)。
     *
     * 时序论证 (单核): schedule() 在步骤 1 之后直到切栈都保持 IF=0, 所以"标记 DEAD"
     * 与"锁外摘链"之间不可能有第二个上下文跑进来 join 并回收那块栈 —— 摘链用到的
     * blocked_on 在整个窗口里都还是有效内存。
     *
     * 锁: 这里用 irqsave 变体 (与步骤 1/3-7 的路径 A spin_lock 写法不同) —— 因为
     * schedule() 进来就 cli 了, 此刻 intr_save() 拿到的就是 IF=0, 还原后仍是 IF=0,
     * 两种写法完全等价; 保留 irqsave 是为了让这段"可能顺手被复制到 ISR 路径"的代码
     * 本身是安全的。
     */
    int terminated_any = 0;
    for (;;) {
        struct wait_node *victim = NULL;
        uint32_t victim_parent = 0;
        int did = 0;

        uint64_t f = spin_lock_irqsave(&g_sched_lock);
        for (struct kthread *t = g_all; t != NULL; t = t->all_next) {
            if (t->state != KT_DEAD && t->pending_default_term != 0) {
                uint32_t sig = (uint32_t)__builtin_ctz((unsigned)t->pending_default_term);

                t->state      = KT_DEAD;
                t->exit_code  = 128 + (int)sig;     /* 信号终止的传统退出码 */
                rq_remove_locked(t);
                victim = t->blocked_on;             /* 拿到手, 锁外摘链 */
                t->blocked_on = NULL;
                victim_parent = t->parent_id;       /* 阶段 7: 被信号终止也要唤醒父 */
                did = 1;
                break;                              /* 一次只处理一个 */
            }
        }
        spin_unlock_irqrestore(&g_sched_lock, f);

        if (victim != NULL)
            wait_queue_unlink(victim);              /* 锁外: 只取 wq->lock */

        /*
         * 阶段 7: 被信号终止的线程若已有父, 唤醒父的 SYS_wait —— 与 kthread_exit
         * 完全同一条纪律 (先 KT_DEAD, 再锁外查父 + 唤醒)。用 sched_find_by_id 而不是
         * 缓存指针: 锁已经放开, 任何缓存下来的 TCB 指针都可能失效。
         */
        if (victim_parent != 0) {
            struct kthread *parent = sched_find_by_id(victim_parent);

            if (parent != NULL)
                wait_queue_wake_all(&parent->wait_children_wq);
        }

        if (!did)
            break;                                  /* 用 did 判断, 不能用 victim */

        terminated_any = 1;
    }

    /*
     * 有线程被终止 -> 唤醒 join 者 (它们可能正睡在 g_join_wq 上等 KT_DEAD)。
     * 必须在 g_sched_lock 之外做 (锁序 wq->lock -> g_sched_lock)。
     */
    if (terminated_any)
        wait_queue_wake_all(&g_join_wq);

    /* ---------------- 步骤 3: 只从运行队列取 next ---------------- */
    spin_lock(&g_sched_lock);

    while ((next = rq_pop_head_locked()) != NULL) {
        if (next == g_idle || next->state == KT_DEAD)
            continue;                               /* idle/死线程绝不能被选中 */
        break;
    }

    /* ---------------- 步骤 4: 队列空 -> 兜底 idle ---------------- */
    if (next == NULL) {
        next = g_idle;
        if (next->state != KT_RUNNABLE) {
            kprintf("sched: FATAL idle not runnable\n");
            panic("sched: idle 状态机不变量被破坏 (state=%d)", (int)next->state);
        }
    }

    /* ---------------- 步骤 5: 还是自己 -> 不切栈 ---------------- */
    if (next == prev) {
        if (prev != g_idle)
            prev->state = KT_RUNNING;   /* 仍占用 CPU (单就绪线程主动让出时走到这里) */
        g_need_resched = 0;
        spin_unlock(&g_sched_lock);
        return;
    }

    /* ---------------- 步骤 6: 状态迁移 ---------------- */
    if (next != g_idle)
        next->state = KT_RUNNING;
    /* idle 保持 KT_RUNNABLE (全内核唯一的例外) */

    /* ---------------- 步骤 7: 充值时间片 + 交接 g_current ---------------- */
    next->quantum_left = SCHED_QUANTUM;
    g_current = next;
    g_need_resched = 0;

#if SCHED_FIRSTRUN_TRACE
    /*
     * 诊断: 这个线程是不是**第一次**被调度? 只算一次, 不打印 (锁还拿着, kprintf 要取锁)。
     * 用静态位图而不是 TCB 字段: struct kthread 是冻结结构, 诊断不该改它。
     */
    int first_run = 0;
    if (next != g_idle && next->id < BANIX_THREAD_MAX) {
        uint32_t bit = 1u << (next->id % 32u);
        uint32_t wi  = next->id / 32u;
        if ((g_first_run_seen[wi] & bit) == 0u) {
            g_first_run_seen[wi] |= bit;
            first_run = 1;
        }
    }
#endif

    struct kthread *prev_final = prev;

    /* ---------------- 步骤 8: 先释放锁, 再设 rsp0 / 切 CR3 ---------------- */
    spin_unlock(&g_sched_lock);         /* 绝不持锁切栈 */

#if SCHED_FIRSTRUN_TRACE
    /* 锁外打印: kprintf 有自己的锁, 持 g_sched_lock 调它会破坏"wq->lock -> sched"的单向锁序纪律 */
    if (first_run)
        kprintf("[sched] first-run tid=%u name=%s\n",
                (unsigned)next->id, next->name);
#endif

    tss_set_rsp0(next->stack_base + next->stack_size);

    /*
     * 阶段 4: 切到目标线程的地址空间 (NULL = 切回 paging_init() 那棵内核根表,
     * 即 idle/boot/纯内核线程)。
     *
     * 为什么"已经在别的栈上跑了几条指令"仍然安全: 所有内核栈都落在**共享的内核高半区**
     * —— boot/idle 的栈在内核映像里, 其余线程的栈来自 kmalloc_aligned(..., 4096)
     * (返回 HHDM 虚拟地址)。HHDM 与内核映像在每个地址空间里都通过
     * paging_clone_kernel_half 共享, 所以换 CR3 前后的代码与栈在两种地址空间下
     * 都可达; 真正需要"已经切好"的是**接下来**要取的用户指令/数据。
     *
     * 这里刻意**强引用** vspace_switch (而不是像 reap 钩子那样用 weak):
     * 阶段 4 起它是必然存在的正式接口, 少了它就该在链接期暴露出来 ——
     * 静默跳过一次 CR3 切换的后果是"用内核地址空间取用户指令 -> 立刻 #PF",
     * 那种失败比链接错误难查得多。
     */
    vspace_switch(next->vspace);

    /* ---------------- 步骤 9: 切栈 ---------------- */
    if (prev_final == NULL) {
        /*
         * 防御分支 (理论上不可达: sched_init 之后 g_current 恒非 NULL):
         * 没有可保存的上下文, 直接认领 next, 不切栈, 免得 context_switch 解引用 NULL。
         */
        return;
    }

    context_switch(prev_final, next);
}

void sched_yield(void)
{
    uint64_t f = intr_save();           /* 路径 A: 保留调用者的 IF */
    schedule();
    intr_restore(f);
}

/* --------------------- syscall 栈溢出: 响亮失败, 绝不静默继续 ---------------------
 *
 * 由 arch/x86_64/syscall_entry.S 在**栈底哨兵被改写**后调用 (per-thread syscall 栈,
 * 尺寸与魔数见 include/kernel/syscall_stack.h)。
 *
 * 调用约定: 入口在调用本函数**之前**已把 %rsp 换到早期的静态栈 (linux_ksyscall_stack_top),
 * 因为 per-thread syscall 栈此刻已经被写坏 —— 本函数的帧绝不能落在它上面。
 * 参数按 SysV: %rdi=stack_base, %rsi=stack_top, %rdx=expected, %rcx=actual。
 *
 * 为什么必须显式终止而不是"返回一个错误码了事": 栈已经被写坏, 而栈上正躺着派发器的返回
 * 地址链。**静默地继续** (不管是 sysretq 回用户态还是继续返回) 都会把这类缺陷变回
 * "内核在无关函数里取指 #PF"的考古题 —— 本项目正是这么花掉大量时间的。这里宁可把线程
 * 明确杀掉并把现场打进日志。
 *
 * 退出码 139 = 128 + SIGSEGV(11): 与用户态可见的段错误约定一致, 便于上层断言。
 */
void linux_syscall_stack_overflow(uint64_t stack_base, uint64_t stack_top,
                                  uint64_t expected, uint64_t actual)
{
    struct kthread *me = sched_current();

    kprintf("[SYSCALL-STACK-OVERFLOW] tid=%lu name=%s base=0x%lx top=0x%lx size=%lu "
            "expected=0x%lx actual=0x%lx\n",
            (unsigned long)((me != NULL) ? (uint64_t)me->id : 0ull),
            (me != NULL) ? me->name : "(null)",
            (unsigned long)stack_base, (unsigned long)stack_top,
            (unsigned long)SYSCALL_STACK_SIZE,
            (unsigned long)expected, (unsigned long)actual);
    kprintf("[SYSCALL-STACK-OVERFLOW] per-thread syscall stack written past its bottom; "
            "terminating this thread instead of returning on a corrupted stack\n");

    /* 切到**线程内核栈**再退出 —— 与 linux_syscall.c 的 exit 路径同一手法 (那边解释了
     * 为什么不能直接在 syscall 栈上退出): kthread_exit 永不返回, 它会把"当前栈"交给
     * 调度/回收路径, 而回收对象是线程自己的内核栈。 */
    uint64_t ktop = (me != NULL) ? (me->stack_base + me->stack_size) : 0;
    if (me == NULL || ktop == 0)
        panic("syscall stack overflow with no usable thread kernel stack");

    __asm__ __volatile__("movq %%rax, %%rsp\n\tjmp kthread_exit"
                         :: "a"(ktop - 8u), "D"((long)139) : "memory");
    __builtin_unreachable();
}

/* -------------------------------- 线程创建 --------------------------------
 *
 * kthread_create (纯内核线程) 与 kthread_create_user (阶段 4 用户线程) 走**同一条**
 * 伪造帧路径, 只差三个字段: vspace / user_entry / user_stack_top。着陆点都是
 * kthread_entry_trampoline -> kthread_start, 由 kthread_start 决定"进用户态还是调 fn"。
 * 放在同一个 static 里实现, 是为了保证"新 TCB 的每个字段都被显式初始化"这件事
 * 只有一处, 不会出现某条路径漏了 fds/cwd 这种野指针。
 */
static uint32_t kthread_alloc_common(const char *name, void (*fn)(void *), void *arg,
                                     uint64_t user_entry, uint64_t user_stack_top,
                                     struct vspace *vs, uint32_t parent_id,
                                     const struct regs *fork_regs)
{
    /* 容量快查 (避免线程已满时白分配); 真正插入前会再查一次 */
    uint64_t f = spin_lock_irqsave(&g_sched_lock);
    int room = (g_thread_count < BANIX_THREAD_MAX);
    spin_unlock_irqrestore(&g_sched_lock, f);
    if (!room)
        return KTHREAD_ID_INVALID;

    /*
     * 分配放在调度器锁之外: kheap 有自己的一把锁, 在持 g_sched_lock 时调 kmalloc 会把
     * "调度器锁 -> 堆锁"变成事实上的锁序 (虽然堆不会反向取调度器锁, 但没必要冒这个险,
     * 也不该关着中断等一次可能取页的分配)。
     */
    struct kthread *t = kzalloc(sizeof *t);
    if (t == NULL)
        return KTHREAD_ID_INVALID;

    void *stack = kmalloc_aligned(KTHREAD_STACK_SIZE, 4096);
    if (stack == NULL) {
        kfree(t);
        return KTHREAD_ID_INVALID;
    }

    f = spin_lock_irqsave(&g_sched_lock);

    if (g_thread_count >= BANIX_THREAD_MAX) {
        spin_unlock_irqrestore(&g_sched_lock, f);
        kfree(stack);
        kfree(t);
        return KTHREAD_ID_INVALID;
    }

    uint32_t id = alloc_id_locked();
    if (id == KTHREAD_ID_INVALID) {
        spin_unlock_irqrestore(&g_sched_lock, f);
        kfree(stack);
        kfree(t);
        return KTHREAD_ID_INVALID;
    }

    /*
     * 逐字段显式初始化。**刻意不依赖 kzalloc 的清零**: 分配器换了实现 (kmalloc)
     * 就会留下垃圾值, 而阶段 5 的回收路径会拿 fds 去 free —— 那就是野指针。
     */
    t->stack_base   = (uint64_t)(uintptr_t)stack;
    t->stack_size   = KTHREAD_STACK_SIZE;
    t->stack_owned  = true;
    /* A1: 每线程的 Linux syscall 栈 + 寄存器快照区 (per-thread, 与 TCB 同生命周期)。
     * 原由: 线程在 Linux 号位里让出/阻塞时, 换出保存的 RSP 会指向"当时用的那份栈";
     * 若全线程共用一份, 醒来就在**别人的栈**上继续 ⇒ 覆盖别人已保存的帧槽(含返回地址)
     * ⇒ ret 到零扩展地址 ⇒ 取指 #PF。这就是 A1 要根治的那条。
     * syscall_stack_top 与 TSS.rsp0 **无关** (那是中断入口用的线程内核栈, 保持原样)。
     * 分配失败 ⇒ 不 panic; 调用方见到 NULL 必须**显式拒绝**该线程的 Linux 号位
     * (返回 -ENOMEM), 绝不静默退化到共享栈 —— 静默退化 = 缺陷复发。
     *
     * 尺寸: **实测**决定, 不是猜的。`-fstack-usage` (-O2, 与内核同旗标) 量到最深一条链
     * (munmap -> vspace_unmap -> pmm_free_page, 以及其中的 kprintf/kvprintf 分支) 最坏约
     * 1.6 KiB, 其中 kvprintf 一项 1168 B; 即使把 linux_read/write (约 590 B) 也算进来也 <2.3 KiB。
     * 所以 16 KiB 保留 —— 盲目扩大不修任何已知缺陷, 只会把真凶藏得更深, 并让哨兵更难触发。
     * 尺寸与魔数的**唯一来源**是 include/kernel/syscall_stack.h (syscall_entry.S 也从那里取)。
     */
    t->syscall_stack = kmalloc_aligned(SYSCALL_STACK_SIZE, 4096u);
    t->syscall_ctx   = kmalloc(128u);
    if (t->syscall_stack == NULL || t->syscall_ctx == NULL) {
        if (t->syscall_stack != NULL) kfree(t->syscall_stack);
        if (t->syscall_ctx != NULL)   kfree(t->syscall_ctx);
        t->syscall_stack     = NULL;
        t->syscall_ctx       = NULL;
        t->syscall_stack_top = 0;
    } else {
        t->syscall_stack_top = (uint64_t)(uintptr_t)t->syscall_stack + SYSCALL_STACK_SIZE;
    }
    t->id           = id;
    t->state        = KT_RUNNABLE;
    t->exit_code    = 0;
    t->joined       = false;
    t->reapable     = false;            /* 阶段 3 语义: 只由 kthread_join 回收 */
    t->fn           = fn;               /* 用户线程必须为 NULL */
    t->arg          = arg;
    t->quantum_left = SCHED_QUANTUM;
    t->wake_deadline = 0;
    t->total_ticks  = 0;
    t->blocked_on   = NULL;
    t->join_wq      = &g_join_wq;       /* 全局 join 队列, 见文件头 */
    t->rq_next      = NULL;
    t->all_next     = NULL;
    t->vspace       = vs;               /* 内核线程为 NULL */
    t->user_entry   = user_entry;
    t->user_stack_top = user_stack_top;
    t->fds          = NULL;             /* 阶段 5 才填 */
    t->cwd          = NULL;             /* 阶段 5 才填 */
    /*
     * 阶段 7: 进程关系。两条都必须在这里初始化 —— 这是**唯一**的动态 TCB 分配点
     * (kthread_create / kthread_clone / kthread_create_user / _forked 都走这里)。
     * wait_children_wq 是内嵌对象: 不 init 就是"孩子退出时唤醒一个未初始化的队列",
     * 表现为随机唤醒/踩垃圾指针, 是最难查的一类。
     */
    t->parent_id    = parent_id;        /* 0 = 无父 (init/boot/内核线程) */
    wait_queue_init(&t->wait_children_wq);
    if (name != NULL) {
        strncpy(t->name, name, KTHREAD_NAME_MAX);
        t->name[KTHREAD_NAME_MAX - 1] = '\0';
    } else {
        t->name[0] = '\0';
    }

    if (fork_regs != NULL)
        kthread_forge_fork_frame(t, fork_regs);
    else
        kthread_forge_frame(t);

    all_push_locked(t);
    g_thread_count++;
    rq_push_tail_locked(t);

    spin_unlock_irqrestore(&g_sched_lock, f);
    return id;
}

uint32_t kthread_create(const char *name, void (*fn)(void *), void *arg)
{
    if (fn == NULL)
        return KTHREAD_ID_INVALID;

    return kthread_alloc_common(name, fn, arg, 0, 0, NULL, 0, NULL);
}

uint32_t kthread_clone(const char *name, void (*fn)(void *), void *arg)
{
    /* 见 sched.h: 不做栈拷贝 fork; 语义等价于"父线程继续, 子线程从 fn 开始" */
    return kthread_create(name, fn, arg);
}

uint32_t kthread_create_user(const char *name, uint64_t entry, uint64_t stack_top,
                             struct vspace *vs)
{
    /*
     * 用户线程没有内核入口函数: fn 必须为 NULL。
     * vs == NULL 会退化成"内核线程却要走 user_enter", entry == 0 会跳到空页 ——
     * 两种都是调用方错误, 明确拒绝 (返回 KTHREAD_ID_INVALID, 与 sched.h 一致)。
     */
    if (vs == NULL || entry == 0)
        return KTHREAD_ID_INVALID;

    return kthread_alloc_common(name, NULL, NULL, entry, stack_top, vs, 0, NULL);
}

uint32_t kthread_create_user_forked(const char *name, const struct regs *parent_regs,
                                    struct vspace *vs)
{
    /*
     * 三条前置检查 (全部在分配之前, 失败不留任何痕迹):
     *   - vs == NULL: fork 的子进程必须有**自己**的地址空间 (由 fork.c 用
     *     vspace_clone_user 事先建好);
     *   - parent_regs == NULL: 没有现场就没有"从同一调用点恢复"可言;
     *   - fork_child_entry == NULL: arch 层没链接 (weak 解析为 0) —— 这是配置错误,
     *     明确失败, 绝不拿 0 当地址跳。
     */
    if (vs == NULL || parent_regs == NULL)
        return KTHREAD_ID_INVALID;

    if (fork_child_entry == NULL) {
        kprintf("sched: FATAL fork_child_entry 未实现 (task-49 的 fork_entry.S 未链接)\n");
        return KTHREAD_ID_INVALID;
    }

    /*
     * 父子关系: 谁是"fork 我"的那个线程。parent_id 是唤醒父进程 SYS_wait 的唯一依据,
     * 必须在创建时就记好 —— 事后补会有"孩子先退出"的竞态窗口。
     * 注意 reapable 保持 false (kthread_alloc_common 的默认): fork 出来的子进程
     * **必须由父 wait 回收**, 否则父的 SYS_wait 可能去动一个已释放的 TCB;
     * 父先死的情况由 sched_orphan_children() 接手。
     */
    struct kthread *me = g_current;
    uint32_t parent = (me != NULL) ? me->id : 0u;

    /* user_entry/user_stack_top 只用于诊断 (fork 子线程走 fork_child_entry, 不走
       kthread_start 的 user_enter 分支): 取父现场的 RIP 与用户 RSP 更有信息量。 */
    uint64_t rip = parent_regs->rip;
    uint64_t usp = ((const uint64_t *)(const void *)parent_regs)[20];   /* [regs + 160] */

    return kthread_alloc_common(name, NULL, NULL, rip, usp, vs, parent, parent_regs);
}

/* 新线程的第一个 C 函数 (trampoline 调进来), 从 sched_current() 取自己的信息。 */
void kthread_start(void)
{
    struct kthread *me = g_current;

    /* 帧里的 rflags=0x202 已经开中断; 这里再确保一次, 让线程体在 IF=1 下运行 */
    intr_enable();

    /*
     * 阶段 4: vspace != NULL ⇒ 这是用户线程, 直接进用户态 (user_enter 不返回)。
     * 此时 fn 必然为 NULL (kthread_create_user 保证), 所以下面那个分支不会被绕过。
     */
    if (me != NULL && me->vspace != NULL) {
        if (user_enter == NULL) {
            /* weak 引用解析为 0: 属于"配置错误"而不是可恢复错误, 明确失败 */
            kprintf("sched: FATAL user_enter 未实现 (task-17 未链接)\n");
            panic("sched: 用户线程无法进入用户态");
        }
        user_enter(me->user_entry, me->user_stack_top);   /* noreturn */
    }

    if (me != NULL && me->fn != NULL)
        me->fn(me->arg);

    kthread_exit(0);
    __builtin_unreachable();
}

/* -------------------------------- 退出与 join -------------------------------- */

void kthread_exit(int code)
{
    /*
     * noreturn 函数用 intr_disable(): 若用 intr_save(), 变量 f 会"被赋值但从未使用"
     * (-Wunused-but-set-variable), 而我们本来也不需要恢复 IF。
     */
    intr_disable();

    struct wait_queue *jw = &g_join_wq;
    uint32_t parent_id = 0;

    spin_lock(&g_sched_lock);           /* 路径 A: IF 已经是 0 */
    struct kthread *me = g_current;
    if (me != NULL) {
        me->state         = KT_DEAD;
        me->exit_code     = code;
        me->quantum_left  = 0;
        me->wake_deadline = 0;
        parent_id         = me->parent_id;   /* 锁内取走: 锁外只按 id 查, 不碰 me */
        if (me->join_wq != NULL)
            jw = me->join_wq;
    }
    spin_unlock(&g_sched_lock);         /* **先解锁** */

    /*
     * 再唤醒 join 者。顺序不能反: 持 g_sched_lock 时调 wake_all 会走进
     * g_sched_lock -> wq->lock -> (wake hook) -> g_sched_lock 的自死锁。
     */
    wait_queue_wake_all(jw);

    /*
     * 阶段 7: 有父的话, 还要唤醒父进程的 SYS_wait。
     *   顺序: 先 KT_DEAD (上面锁内已标), 再锁外查父 + 唤醒 —— 与 join 同一条纪律。
     *   父可能已经不在了 (先死): sched_find_by_id 返回 NULL, 那就什么都不做,
     *   那个僵尸由 reap.c 调用 sched_orphan_children() 接手。
     */
    if (parent_id != 0) {
        struct kthread *parent = sched_find_by_id(parent_id);

        if (parent != NULL)
            wait_queue_wake_all(&parent->wait_children_wq);
    }

    /* me 已是 KT_DEAD: 步骤 1 不会把它放回队列, 从此永不再被调度 */
    schedule();
    __builtin_unreachable();
}

/* join 的等待条件: 目标已经从全线程链上消失, 或已经 KT_DEAD */
static int join_cond(void *ctx)
{
    const uint32_t *tid = (const uint32_t *)ctx;

    uint64_t f = spin_lock_irqsave(&g_sched_lock);
    struct kthread *t = find_by_id_locked(*tid);
    int done = (t == NULL) || (t->state == KT_DEAD);
    spin_unlock_irqrestore(&g_sched_lock, f);

    return done;
}

int kthread_join(uint32_t tid, int *exit_code)
{
    if (tid == KTHREAD_ID_IDLE || tid == KTHREAD_ID_INVALID)
        return BANIX_ENOENT;            /* idle 永不退出; INVALID 不是线程 */

    for (;;) {
        uint64_t f = spin_lock_irqsave(&g_sched_lock);
        struct kthread *t = find_by_id_locked(tid);
        struct kthread *me = g_current;

        if (t == NULL || t->joined) {
            spin_unlock_irqrestore(&g_sched_lock, f);
            return BANIX_ENOENT;        /* 不存在, 或已被别人 join 过 */
        }
        if (me != NULL && t == me) {
            spin_unlock_irqrestore(&g_sched_lock, f);
            return BANIX_EINVAL;        /* 自己 join 自己必然死锁 */
        }

        if (t->state != KT_DEAD) {
            /* 目标还在跑/在睡: 到全局 join 队列上等它死 */
            t->join_wq = &g_join_wq;
            spin_unlock_irqrestore(&g_sched_lock, f);

            (void)wait_event_timeout(&g_join_wq, join_cond, &tid, UINT64_MAX);
            continue;                   /* 醒来重新判定 (可能被别人抢先 join) */
        }

        /*
         * 目标已死: 认领回收责任。joined 置位后其他 join 者会走上面的 ENOENT 分支,
         * 所以栈/TCB 只会被释放一次。idle 的回收循环也只处理 reapable=true 的线程,
         * 而 kthread_create/create_user 建的都是 reapable=false ⇒ 两边不会撞车。
         */
        t->joined = true;
        int code = t->exit_code;

        all_remove_locked(t);
        if (g_thread_count > 0)
            g_thread_count--;

        spin_unlock_irqrestore(&g_sched_lock, f);

        if (exit_code != NULL)
            *exit_code = code;

        /*
         * 只释放**目标**的栈与 TCB, 与调用者自己的 stack_owned 无关
         * (boot 线程 stack_owned=false, 照样能 join 别人)。
         * 放在锁外: 钩子与 kfree 会取各自的锁。
         * 顺序硬性: banix_reap_thread_resources -> 内核栈 -> TCB (见 sched_destroy_thread)。
         * 安全性: join 者运行在自己的地址空间/内核空间, 所以在这里销毁目标的 vspace
         * 天然安全 —— 这正是 reap.h 允许的两个回收点之一。
         */
        sched_destroy_thread(t);
        return BANIX_OK;
    }
}

/* -------------------------------- 阶段 7: 父子关系 -------------------------------- */

/*
 * 找到并**回收**自己 (parent_id) 的一个已退出的子进程。
 *
 * 【为什么这件事必须在 sched.c 里一次做完, 而不是"给我一个查找接口, 我自己收"】
 *   1. sched_find_by_id() 返回的是**指针**; 单核下从"拿到指针"到"用它"之间可能发生
 *      抢占, 那个 TCB 可能已经被别的路径 (另一个 wait / idle 回收 / join) 释放 ——
 *      调用方"先查再自己收"就是 use-after-free。这里在**同一把 g_sched_lock 内**
 *      完成"判定 + 摘链 + 标记", 返回给调用方的只有 id 与退出码, 不带任何指针。
 *   2. 回收要释放内核栈与 TCB, 那是调度器的私事 (它才知道正确时机与锁序)。
 *      所以这里**复用 kthread_join 的认领纪律与 sched_destroy_thread()**,
 *      绝不另写一份"回收 TCB"的代码 —— 阶段 6 那个 "同一文件内部约定不一致" 的
 *      bug 就是这么来的。
 *
 * 只回收 KT_DEAD 且 parent_id 匹配、且尚未被别人认领 (joined == false) 的子进程;
 * 活着的子进程绝不碰。没有符合条件的 -> 返回 0 (调用方据此去 wait_children_wq 睡)。
 */
uint32_t sched_take_dead_child(uint32_t parent_id, int *exit_code_out)
{
    if (parent_id == 0)
        return 0;                       /* 无父者没有"孩子"可收 (0 是 sentinel) */

    uint64_t f = spin_lock_irqsave(&g_sched_lock);

    struct kthread *child = NULL;
    for (struct kthread *t = g_all; t != NULL; t = t->all_next) {
        if (t->parent_id == parent_id && t->state == KT_DEAD && !t->joined) {
            child = t;
            break;
        }
    }

    if (child == NULL) {
        spin_unlock_irqrestore(&g_sched_lock, f);
        return 0;                       /* 没有僵尸: 调用方去睡, 醒来再问一次 */
    }

    /* 认领 (与 kthread_join 完全一致的三个动作: joined 闸门 + 摘链 + 计数) */
    child->joined = true;
    uint32_t id   = child->id;
    int      code = child->exit_code;

    all_remove_locked(child);
    if (g_thread_count > 0)
        g_thread_count--;

    spin_unlock_irqrestore(&g_sched_lock, f);

    if (exit_code_out != NULL)
        *exit_code_out = code;

    /* 锁外回收: 钩子 -> 内核栈 -> TCB (sched_destroy_thread, 与 join 同一份代码) */
    sched_destroy_thread(child);
    return id;
}

/*
 * 父线程被回收时, 把它留下的孩子关系处理掉 (由 reap.c 调用)。
 *
 *   - KT_DEAD 的孩子: 改成 reapable = true, 交给 idle 回收。**必须**, 否则每次
 *     "父先死 + 孩子已退出" 都泄漏一个 TCB + 内核栈 (fork 子线程 reapable = false,
 *     本来只有父的 SYS_wait 会收它们)。
 *   - 活着的孩子: `parent_id = 0` (于是 getppid 返回 0) **且 reapable = true**。
 *
 * 【为什么活着的孩子也要置 reapable —— 这不是"放宽闸门", 请不要改回去】
 *   reapable = false 的意义是"**父进程必须 wait 它**"; 这个义务**只在父活着的时候
 *   成立**。孤儿化意味着父已经死了 ==> 不会再有人来 wait 它 ==> 等它将来退出时若
 *   仍是 false, 它就是一个**谁都收不了**的僵尸 (idle 只收 KT_DEAD && reapable;
 *   sched_take_dead_child(0) 的 0 是 sentinel), 每例泄漏 1 个 TCB + 1 个内核栈 ——
 *   这正是本函数存在的理由, 只处理"现在已经是僵尸"的那些显然不够。
 *   **这不会让 idle 误收活线程**: 回收条件里的 KT_DEAD 是一道**独立**闸门, 给活线程
 *   置 reapable 只是把"它将来死了可以被收"这件事打开; 活着的线程一概不受影响。
 *   (Lead 已把同一段推理写进 include/kernel/sched.h 的 reapable 字段注释。)
 *
 * parent_id == 0 表示"无父", 那不是任何人的孩子: 直接返回 0 (否则会把一堆
 * 本来就没有父的线程当成"被改动过", 计数也没意义)。
 *
 * 返回值: 被改动的线程数 (诊断用)。
 */
uint32_t sched_orphan_children(uint32_t parent_id)
{
    if (parent_id == 0)
        return 0;

    uint32_t changed = 0;

    uint64_t f = spin_lock_irqsave(&g_sched_lock);
    for (struct kthread *t = g_all; t != NULL; t = t->all_next) {
        if (t->parent_id != parent_id)
            continue;

        if (t->state == KT_DEAD) {
            t->reapable = true;         /* 僵尸: 交给 idle */
        } else {
            /*
             * 活着的孩子: 变成无父, 并且**同时**打开 reapable。
             * 父已死 ⇒ "父必须 wait" 的义务没有承担者了 ⇒ 它将来退出时必须能被回收。
             * 活线程绝不会因此被回收 (idle 的回收条件还要求 KT_DEAD)。
             */
            t->parent_id = 0;
            t->reapable  = true;
        }

        changed++;
    }
    spin_unlock_irqrestore(&g_sched_lock, f);

    return changed;
}

/* -------------------------------- tick -------------------------------- */

void sched_tick(uint64_t now_ticks)
{
    uint64_t f = spin_lock_irqsave(&g_sched_lock);   /* 路径 B: 从定时器 ISR 进来 */

    /* --- (1) 唤醒到期睡眠者: 与抢占开关无关, 永远执行 ---
     * 放进开关后面的话, preempt-off 时 wait_event_timeout 的超时将永不触发。 */
    for (struct kthread *t = g_all; t != NULL; t = t->all_next) {
        if (t->state == KT_SLEEPING && t->wake_deadline != 0 &&
            (int64_t)(now_ticks - t->wake_deadline) >= 0) {
            t->state = KT_RUNNABLE;
            t->wake_deadline = 0;
            rq_push_tail_locked(t);
        }
    }

    struct kthread *cur = g_current;

    /* --- (2) idle 让位: 与抢占开关无关, 永远执行 ---
     * 否则 idle 在 hlt 里, 被唤醒的线程永远没机会跑。 */
    if (cur == g_idle && g_rq_head != NULL)
        g_need_resched = 1;

    /* --- (3) 时间片记账与抢占: 只有开启时才做 --- */
    if (g_preempt != 0 && cur != NULL && cur != g_idle && cur->state == KT_RUNNING) {
        cur->total_ticks++;
        if (cur->quantum_left > 0)
            cur->quantum_left--;
        if (cur->quantum_left == 0)
            g_need_resched = 1;
    }

    spin_unlock_irqrestore(&g_sched_lock, f);
}

int sched_need_resched(void)
{
    uint64_t f = spin_lock_irqsave(&g_sched_lock);
    int need = g_need_resched;
    g_need_resched = 0;                 /* 读后清: 必须放在 irq_eoi() 之后调用 */
    spin_unlock_irqrestore(&g_sched_lock, f);
    return need;
}

/* --------------------------- 抢占开关 / 睡眠截止 --------------------------- */

void sched_set_preemption(int enabled)
{
    uint64_t f = spin_lock_irqsave(&g_sched_lock);
    g_preempt = enabled ? 1 : 0;
    spin_unlock_irqrestore(&g_sched_lock, f);
}

int sched_preemption_enabled(void)
{
    uint64_t f = spin_lock_irqsave(&g_sched_lock);
    int on = g_preempt;
    spin_unlock_irqrestore(&g_sched_lock, f);
    return on;
}

void sched_set_wake_deadline(uint64_t tick)
{
    uint64_t f = spin_lock_irqsave(&g_sched_lock);
    if (g_current != NULL)
        g_current->wake_deadline = tick;
    spin_unlock_irqrestore(&g_sched_lock, f);
}

void *sched_current_token(void)
{
    /* 不取锁: waitqueue 在登记节点时会调用它。NULL = 不在线程上下文 */
    return (void *)g_current;
}

/* --------------------------- 给 signal.c / crash-dump 的最小接口 ---------------------------
 *
 * 这四个函数不在 sched.h 里 (那是冻结头), 由调用方自己前置声明:
 *     void sched_make_runnable(struct kthread *t);
 *     struct kthread *sched_find_by_id(uint32_t tid);
 *     int sched_signal_pending(struct kthread *t, uint32_t sig, int default_term);
 *     int sched_signal_send(uint32_t tid, uint32_t sig, int default_term);
 *
 * **按 tid 投递信号一律用 sched_signal_send()**: 它把"查找 + 置位"放进同一个临界区,
 * 因此不存在"查完之后目标被 join 回收"的窗口。sched_signal_pending() 只给
 * signal_send_current() 那种"目标是 sched_current() 自己"的路径用 (指针必然有效)。
 *
 * 【锁约束】这四个都会取 g_sched_lock (irqsave)。**不要在 panic/崩溃转储路径里调用**
 * (那时锁可能已被死在手里的上下文持有) —— 那类路径只用 sched_dump()/sched_thread_count()
 * 这两个无锁只读接口。
 */

/*
 * 把一个睡眠中的线程变成可运行 (入运行队列)。幂等:
 *   只有 KT_SLEEPING 会被迁移, KT_DEAD / KT_RUNNABLE / KT_RUNNING 一律 no-op ——
 *   这条规则同时保证了两个不变量: "没有线程同时是 RUNNING 又在队列里"、
 *   "不会重复入队把 rq_next 连成环"。
 */
void sched_make_runnable(struct kthread *t)
{
    if (t == NULL || t == g_idle)
        return;                         /* idle 永不入队 */

    uint64_t f = spin_lock_irqsave(&g_sched_lock);
    if (t->state == KT_SLEEPING) {
        t->state = KT_RUNNABLE;
        t->wake_deadline = 0;
        rq_push_tail_locked(t);
    }
    spin_unlock_irqrestore(&g_sched_lock, f);
}

/*
 * 按 id 线性扫描全线程链 (BANIX_THREAD_MAX=64 的量级足够了)。
 * 返回的指针在目标被 join 回收后就失效 —— 调用方必须自己保证"用的时候它还在",
 * 崩溃转储这种只读诊断场景可以接受这一点。
 */
struct kthread *sched_find_by_id(uint32_t tid)
{
    uint64_t f = spin_lock_irqsave(&g_sched_lock);
    struct kthread *t = find_by_id_locked(tid);
    spin_unlock_irqrestore(&g_sched_lock, f);
    return t;
}

/*
 * 在**已持有 g_sched_lock** 的前提下给 t 挂一个待处理信号。
 * default_term != 0 时同时记入 pending_default_term, 于是 schedule() 的步骤 2 会终止它
 * (exit_code = 128 + 信号号)。若目标正在睡眠, **顺手把它变成可运行**: 信号必须能打断
 * 阻塞等待, 否则被信号叫醒的线程永远得不到处理机会。
 */
static int signal_apply_locked(struct kthread *t, uint32_t sig, int default_term)
{
    if (t == NULL || sig == 0u || sig >= 32u)
        return BANIX_EINVAL;        /* 位图放不下 (调用方 signal.c 已按 BANIX_NSIG 校验) */

    t->pending_signals |= (1u << sig);
    if (default_term)
        t->pending_default_term |= (1u << sig);
    if (t->state == KT_SLEEPING) {
        t->state = KT_RUNNABLE;
        t->wake_deadline = 0;
        rq_push_tail_locked(t);
    }
    return BANIX_OK;
}

/*
 * 给**已知的**目标线程挂一个待处理信号。
 * 调用方必须保证 t 在调用期间有效 —— 典型用法是 signal_send_current() 里的
 * sched_current(): 自己是当前线程, 指针必然有效。按 tid 投递请用 sched_signal_send()。
 */
int sched_signal_pending(struct kthread *t, uint32_t sig, int default_term)
{
    if (t == NULL || sig == 0u || sig >= 32u)
        return BANIX_EINVAL;

    uint64_t f = spin_lock_irqsave(&g_sched_lock);
    int rc = signal_apply_locked(t, sig, default_term);
    spin_unlock_irqrestore(&g_sched_lock, f);
    return rc;
}

/*
 * 原子版信号投递: 在**同一个** g_sched_lock 临界区内完成
 *   "按 tid 找到目标 + 置 pending_signals + (default_term 时) 置 pending_default_term
 *    + 目标在睡则置 KT_RUNNABLE 并尾插运行队列"。
 *
 * 为什么调用方不能拆成 sched_find_by_id() + sched_signal_pending() 两步:
 * 两次取锁之间目标可能已经退出并被 kthread_join 回收 (TCB 被 kfree), 第二次解引用
 * 就是 use-after-free —— 而且那条链上还可能被新线程重新分配, 于是静默改到别人头上。
 * 本函数把"找到"和"置位"放进同一临界区, 从结构上消除这个窗口。
 *
 * 返回: BANIX_OK = 成功; BANIX_ENOENT = tid 是 KTHREAD_ID_IDLE / KTHREAD_ID_INVALID /
 *       全线程链里不存在; BANIX_EINVAL = sig 越界 (signal.c 已先按 BANIX_NSIG 校验过,
 *       这里是防御性的兜底)。
 * 【符号提醒】error.h 里的这些宏**本身就是负数** (BANIX_ENOENT == -2), 所以代码里是
 * `return BANIX_ENOENT;`、比较也用宏本身。写成 `-BANIX_ENOENT` 等于 +2, 会永远不相等。
 */
int sched_signal_send(uint32_t tid, uint32_t sig, int default_term)
{
    if (tid == KTHREAD_ID_IDLE || tid == KTHREAD_ID_INVALID)
        return BANIX_ENOENT;
    if (sig == 0u || sig >= 32u)
        return BANIX_EINVAL;

    uint64_t f = spin_lock_irqsave(&g_sched_lock);
    struct kthread *t = find_by_id_locked(tid);     /* 与置位同临界区: 不可能被回收 */
    int rc = (t == NULL) ? BANIX_ENOENT : signal_apply_locked(t, sig, default_term);
    spin_unlock_irqrestore(&g_sched_lock, f);
    return rc;
}

/* -------------------------------- 诊断 -------------------------------- */

static const char *sched_state_name(enum kthread_state s)
{
    switch (s) {
    case KT_UNUSED:   return "UNUSED";
    case KT_RUNNABLE: return "RUNNABLE";
    case KT_RUNNING:  return "RUNNING";
    case KT_SLEEPING: return "SLEEPING";
    case KT_DEAD:     return "DEAD";
    default:          return "?";
    }
}

/*
 * 打印全部线程。**刻意不加调度器锁**: (a) panic 路径不得取锁 (spinlock.h 规则 2);
 * (b) 它可能在 schedule() 的 FATAL 分支 (持有 g_sched_lock) 里被调用。
 * 只读快照, 允许看到瞬态; 代价是不死锁。
 */
void sched_dump(void)
{
    for (const struct kthread *t = g_all; t != NULL; t = t->all_next) {
        kprintf("sched: id=%lu %s state=%s q=%lu deadline=%lu ticks=%lu rsp=0x%lx%s\n",
                (unsigned long)t->id,
                (t->name[0] != '\0') ? t->name : "(unnamed)",
                sched_state_name(t->state),
                (unsigned long)t->quantum_left,
                (unsigned long)t->wake_deadline,
                (unsigned long)t->total_ticks,
                (unsigned long)t->rsp,
                (t == g_current) ? "  <- current" : "");
    }
}
