#ifndef BANIX_KERNEL_SCHED_H
#define BANIX_KERNEL_SCHED_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <kernel/waitqueue.h>   /* 阶段 7: TCB 内嵌 wait_children_wq (父进程等子进程) */

/*
 * ============================ Banix 调度器 (阶段 3) ============================
 *
 * 策略: 单核轮转 (RR), 时间片 SCHED_QUANTUM 个 tick (100 Hz -> 50 ms)。
 * 选 RR 而非 CFS: 阶段 3 只要求"顺序可观察 + 可抢占", RR 行为最容易断言,
 * 且不引入权重/vruntime 的调参面。
 *
 * ------------------------------- 三个特殊线程 -------------------------------
 *   id 0  idle : sched_init() 新建, 有自己 16 KiB 栈。**不进 RR 运行队列**,
 *                只在"运行队列为空"时被选中; 入口是 hlt 循环, 永不睡眠/退出。
 *   id 1  boot : kmain 的当前上下文 (栈是 .bss 里的 BSP 栈, stack_owned=false)。
 *                sched_init() 之后 kmain 继续以 boot 线程身份执行 selftest 等。
 *   id>=2      : kthread_create/kthread_clone 分配。
 *
 * ------------------------------- 状态机不变量 -------------------------------
 *   - 普通线程: 正在占用 CPU 时 state == KT_RUNNING; 在运行队列里等 CPU 时
 *     state == KT_RUNNABLE; 阻塞时 KT_SLEEPING; 已退出 KT_DEAD。
 *   - **idle 是唯一一个"正在运行时 state 仍为 KT_RUNNABLE"的线程** —— 因为它
 *     永不入运行队列、永不睡眠、永不退出。KT_RUNNING 专指"非 idle 且正在占用
 *     CPU"。写调度代码时必须记住这一点, 不要为 idle 补 KT_RUNNING。
 *   - idle 的 state 恒为 KT_RUNNABLE; 若发现它不是, 说明有人破坏了不变量,
 *     schedule() 会打印 FATAL 并 panic (明确失败, 绝不静默空转)。
 *
 * ------------------------------- 锁与 IF 约定 -------------------------------
 *   调度器只有一把全局锁 (在 sched.c 内, 不对外暴露): 保护运行队列、全线程链、
 *   以及每个线程的 state / quantum_left / wake_deadline / pending_* 字段。
 *
 *   两条取锁路径, 按"这段代码可能被谁调用"选择:
 *
 *     路径 A —— 只用于"必须把 IF=1 转成 0, 然后原子地接着调 schedule()"的地方,
 *               也就是 schedule() 自身、sched_block_current()、sched_yield():
 *                   uint64_t f = intr_save();          // IF -> 0
 *                   spin_lock(&g_sched_lock);          // 非 irqsave 版
 *                   ... 改状态 ...
 *                   spin_unlock(&g_sched_lock);        // IF 仍为 0 —— 无窗口
 *                   schedule();                        // 前提 IF=0 成立
 *                   intr_restore(f);
 *               这样从结构上消除了"解锁后、调 schedule() 之前 IF 回到 1"的窗口。
 *
 *     路径 B —— 其余一切可能被中断路径碰到的代码 (sched_wake_node、signal_send、
 *               sched_tick): spin_lock_irqsave / spin_unlock_irqrestore。
 *
 *   锁序 (冻结): 允许 wq->lock -> g_sched_lock; **绝不反向**。
 *   waitqueue 的 block hook 按约定在**不持有任何锁**时调用, 因此不存在环路。
 *   **绝不在持有 g_sched_lock 时调用 context_switch** —— 否则下一个线程永远拿不到锁。
 *
 *   schedule() 进入时自己 cli(), 返回时 IF 仍为 0; 需要恢复 IF 的调用方用
 *   sched_yield() 或自己在调用前后 intr_save/intr_restore。
 * ============================================================================
 */

/* 线程状态。KT_UNUSED 只表示槽位未用, 正常线程不会是它。 */
enum kthread_state {
    KT_UNUSED = 0,
    KT_RUNNABLE,   /* 就绪, 在运行队列里等 CPU (idle 恒为此值, 且不在队列里) */
    KT_RUNNING,    /* 正在占用 CPU (idle 永远不会是这个值) */
    KT_SLEEPING,   /* 阻塞, 不在队列里, 可能带 wake_deadline */
    KT_DEAD        /* 已退出, 等待 join 回收 */
};

#define KTHREAD_NAME_MAX    16
#define KTHREAD_STACK_SIZE  (16 * 1024)   /* 每线程内核栈 */
#define SCHED_QUANTUM       5             /* tick; 100 Hz -> 50 ms */

#define KTHREAD_ID_IDLE     0u             /* idle 专用, 永不分配 */
#define KTHREAD_ID_BOOT     1u             /* kmain 当前上下文 */
#define KTHREAD_ID_FIRST    2u             /* kthread_create 从此开始分配 */

/*
 * 失败返回值。**刻意与 KTHREAD_ID_IDLE(0) 分开**: 两者若同为 0, 维护者会分不清
 * "拿到的 0 是 idle 还是失败"。因为 id 从 KTHREAD_ID_FIRST(2) 起分配, 0xFFFFFFFF
 * 永远不会被分配出去, 所以它是无歧义的失败值。
 */
#define KTHREAD_ID_INVALID  0xFFFFFFFFu

/*
 * 线程数硬上限。它同时是 signal_send() 线性查找复杂度的前提: signal_send 目前
 * 是 O(N) 线性扫描, 在 64 个线程的量级完全够用; 若要支持上百线程, 需要改成
 * hash 表 (按 id 直接索引或哈希)。
 * 达到上限时 kthread_create/kthread_clone 返回 KTHREAD_ID_INVALID。
 */
#define BANIX_THREAD_MAX    64u

struct wait_queue;   /* join 用; 定义在 waitqueue.h */
struct wait_node;    /* 阻塞登记; 定义在 waitqueue.h */
struct vspace;       /* 阶段 4 的地址空间 (vspace.h) */
struct regs;         /* 阶段 7: 系统调用/异常现场 (isr.h) —— 只以指针形式出现 */
struct fdtable;      /* 阶段 5 的文件描述符表 (vfs.h) */
struct dentry;       /* 阶段 5 的目录项 / 当前工作目录 (vfs.h) */

/*
 * 线程控制块 (TCB)。
 *
 * 【硬契约】rsp 必须是**第一个字段** (偏移 0): switch.S 的 context_switch 直接
 * 用 `movq %rsp, (%rdi)` / `movq (%rsi), %rsp` 读写它, 不依赖结构体布局知识。
 * sched.c 里有 offsetof(struct kthread, rsp) == 0 的静态断言守着这一点。
 */
struct kthread {
    uint64_t rsp;              /* context_switch 保存的栈指针; 见上方硬契约 */
    uint64_t stack_base;       /* 内核栈起点 (HHDM 虚拟地址) */
    uint64_t stack_size;
    bool     stack_owned;      /* false: BSP 栈(.bss), 退出时不得释放 */
    uint32_t id;
    enum kthread_state state;
    int      exit_code;        /* 退出码; 被信号终止时为 128 + 信号号 */
    bool     joined;           /* 已被 join 过, 不可重复 join */

    /*
     * 是否允许 idle 回收循环回收本线程 (阶段 4 追加)。
     *
     * 阶段 3 刻意规定"**只有 kthread_join 回收**", 为的是避开这个竞态:
     *   目标线程在 join 者登记等待之前就死了 -> idle 把它回收 -> join 者再去动
     *   一个已释放的 TCB。
     * 所以绝不能改成"idle 无差别回收"。这里用一个显式闸门来区分:
     *   - kthread_create / kthread_clone (阶段 3 既有接口): reapable = false
     *     -> idle **永不**回收它们, 阶段 3 的语义与已验证行为一字不变;
     *   - SYS_spawn 创建的子进程: reapable = true
     *     -> 父进程若被信号杀死, 子进程退出后由 idle 回收, 不至于泄漏。
     *   - SYS_fork 创建的子进程: reapable = **false** —— 必须由父 `SYS_wait` 回收。
     *     理由与阶段 3 的"只有 join 回收"是同一条纪律: 若 idle 抢在父 `wait` 之前
     *     把 TCB 收掉, 父就可能去动一个已释放的 TCB (UAF)。
     *
     *     ★ 但"必须由父回收"这个义务**只在父活着的时候成立**。
     *     `sched_orphan_children()` 孤儿化一个已死父进程的孩子时, 对**活着的**孩子
     *     **也置 reapable = true** —— 因为父已经死了, 不会再有人来 wait 它; 等它将来
     *     退出时若仍是 false, 它就是一个**谁都收不了**的僵尸:
     *       - idle 只收 KT_DEAD && reapable -> 不收;
     *       - `sched_take_dead_child(0)` 的 0 是 sentinel -> 收不到;
     *     于是每例泄漏 1 个 TCB + 1 个内核栈。
     *     **这不会让 idle 误收活线程**: 回收条件里的 KT_DEAD 是一道独立的闸门,
     *     给活线程置 reapable 只是把"它将来死了可以被收"这件事打开。
     *
     * idle 只回收 state == KT_DEAD && reapable 的线程: 活着的子进程绝不会被碰;
     * 正常被 join 回收的子进程, 在 idle 看到它之前就已经没了。
     */
    bool     reapable;
    void   (*fn)(void *);      /* 线程入口 */
    void    *arg;
    uint64_t quantum_left;     /* 本时间片剩余 tick */
    uint64_t wake_deadline;    /* 睡眠到期 tick; 0 = 无截止 (等条件满足) */
    uint64_t total_ticks;      /* 累计运行 tick (仅诊断) */
    uint32_t pending_signals;      /* 待处理信号位图 */
    uint32_t pending_default_term; /* 其中需要"默认终止"动作的位图 */
    char     name[KTHREAD_NAME_MAX];
    struct kthread *rq_next;   /* 运行队列链 (sched.c 私有) */
    struct kthread *all_next;  /* 全线程链 (sched.c 私有) */
    struct wait_queue *join_wq; /* 有人 join 本线程时建立的等待队列 */

    /*
     * 本线程当前登记在哪个等待队列的节点上; NULL = 没有。
     *
     * 【为什么必须有这个字段】wait_node 是**等待者自己栈上**的对象 (阶段 2 的设计:
     * 阻塞不需要分配内存)。如果在线程**阻塞期间**把它终止, 它的栈会被回收, 而节点
     * 还挂在队列链表上 —— 之后任何一次 wait_queue_wake_all() 都会遍历到**已释放的
     * 栈内存**, 即 use-after-free。
     *
     * 因此约定: 终止一个线程时, 若 blocked_on != NULL, 必须**先**用
     * wait_queue_unlink(blocked_on) 把它摘下来, 并把本字段清成 NULL, 然后才能
     * 标记 KT_DEAD / 回收栈。摘链在 g_sched_lock **之外**做, 以维持
     * "wq->lock -> g_sched_lock" 的单向锁序。
     *
     * 由 waitqueue 在阻塞前后负责置位/清零; 调度器只读它来做上面这件事。
     */
    struct wait_node *blocked_on;

    struct vspace *vspace;     /* 阶段 3 恒 NULL; 阶段 4 指向用户地址空间 */
    uint64_t user_entry;       /* 阶段 4: 用户态入口虚拟地址 */
    uint64_t user_stack_top;   /* 阶段 4: 用户栈顶虚拟地址 */

    /*
     * 阶段 5: 每"进程"一份的 fd 表与当前工作目录 (定义在 vfs.h)。
     * 放在 TCB 上而不是单独建 proc 结构: 阶段 4/5 的"进程"就是一个带 vspace 的
     * kthread, 多一层间接没有收益。将来真要拆 proc, 这两项整体搬过去即可。
     */
    struct fdtable *fds;
    struct dentry  *cwd;

    /* ---------------------------- 阶段 7: 进程关系 ----------------------------
     * 阶段 6 的 `spawn` 是"父阻塞等子结束", 父子关系隐含在 kthread_join 的调用里。
     * 阶段 7 的 `fork` + `wait` 需要**显式**的父子关系:
     *   - parent_id: 谁 fork 了我 (0 = init / boot / 内核线程, 即无父);
     *   - wait_children_wq: 我退出时唤醒父进程的 SYS_wait。
     *
     * 内嵌而不是用指针: 每个 TCB 都可能有孩子, 内嵌省掉一次分配和它的失败路径。
     * wait_queue_init() 必须在 TCB 建立时调用 (sched.c 的创建路径 + sched_init)。
     */
    uint32_t         parent_id;
    struct wait_queue wait_children_wq;
    /* ---- phase 7 L1b: Linux-syscall per-thread state (syscall stack, saved
     * context, fs/gs base); saved/restored on switch, never leaked. ---- */
    void    *syscall_stack;      /* syscall stack for this thread (lives in the TCB) */
    uint64_t syscall_stack_top;  /* top of that stack (16B aligned) */
    void    *syscall_ctx;        /* saved syscall context (struct linux_user_ctx) */
    uint64_t fs_base;            /* arch_prctl(ARCH_SET_FS): per-task fs base */
    uint64_t gs_base;            /* same, for gs */

    /* ---- 阶段 7 / A3: program break 的 per-task 状态 (**只追加在末尾**) ----------
     * 这三项原来放在 syscall.c 的 `g_brk[]` 里**按 tid 索引**, 而 tid 会复用 ⇒
     * 新任务会继承旧任务的 break 与 `brk_vma_base`, 最坏的情况是收缩 brk 时去撤销
     * **别人的** VMA_ANON 登记。搬进 TCB 后每个线程一份, 与"进程"一一对应。
     */
    uint64_t brk;                /* program break (精确值, 允许非页对齐) */
    bool     brk_valid;          /* false = 还没被 exec 设过初值 (也没推导过) */
    uint64_t brk_vma_base;       /* 惰性 brk 的 VMA_ANON 起点; 0 = 未登记 */

    /* ---- Linux ABI: 信号掩码与 handler 表 (**只追加在末尾**, 与上面 brk 三项同一纪律) ----
     *
     * **必须 per-task**: 参考实现 (BananaOS-Axion) 的 run9 崩溃根因就是"跨任务信号全局残留"
     * —— 全局的 sig handler/frame 被父任务在 wait4 唤醒后误用, 用**子进程的 handler + 垃圾帧**
     * 投递 ⇒ bash 进 termsig、极小地址 #PF。按 tid 索引的静态表是同一个形状 (tid 复用 ⇒ 新任务
     * 继承上一任的 handler), 所以这里放进 TCB, 与"进程"一一对应。
     *
     * 分配清零: TCB 走 kzalloc (sched.c 的 kthread_alloc_common), 因此新建即干净;
     * 若将来改成非清零分配, 必须在创建路径显式清零这两项。
     */
    uint64_t sig_mask;                                       /* rt_sigprocmask 的屏蔽字 */
    struct { uint64_t handler; uint64_t flags; } sig_act[64]; /* rt_sigaction 的存放表 */
};

/*
 * 汇编入口的偏移契约 (src/kernel/arch/x86_64/syscall_entry.S)。
 *
 * 那个文件在 per-thread 路径 (-DPER_THREAD_SYSCALL_STACK) 里用**立即数偏移**读
 * tcb->syscall_ctx / tcb->syscall_stack_top —— 汇编不能用 offsetof()。偏移写错 =
 * 入口把"每个线程的 syscall 栈/快照"取到错误地址 = **静默毁掉用户寄存器现场**,
 * 而现象是别处的 #PF。
 *
 * 所以在这里把它钉住: 结构体一移动, **C 构建先失败**, 强制同一次改动里更新 .S。
 * 数值不是手数的: 用 x86_64-elf-gcc 编译 build/offprobe.c (对真实头文件取 offsetof)
 * 得到, 与 .S 里的 KTHREAD_SYSCALL_* 三个宏逐字对应。
 */
_Static_assert(offsetof(struct kthread, syscall_stack)     == 208,
               "syscall_entry.S KTHREAD_SYSCALL_STACK 需要同步更新");
_Static_assert(offsetof(struct kthread, syscall_stack_top) == 216,
               "syscall_entry.S KTHREAD_SYSCALL_STACK_TOP 需要同步更新");
_Static_assert(offsetof(struct kthread, syscall_ctx)       == 224,
               "syscall_entry.S KTHREAD_SYSCALL_CTX 需要同步更新");

/* ---------------------------------------------------------------------------
 * 初始化
 * ---------------------------------------------------------------------------
 * 必须在 intr_enable() **之前**调用一次。它做四件事:
 *   1. 把当前执行上下文登记为 boot 线程 (id 1, stack_owned=false);
 *   2. 新建 idle 线程 (id 0, 16 KiB 自有栈, 入口 idle_main);
 *   3. 注册 waitqueue 的 block/wake hook (见 waitqueue.h);
 *   4. timer_set_tick_hook(sched_tick) 并打开抢占。
 * 依赖: kheap_init / timer_init 已完成。
 */
void sched_init(void);

/* 当前正在运行的线程。任何时候调用都安全, 不取锁。 */
struct kthread *sched_current(void);
uint64_t sched_current_fs_base(void);   /* used by acpi-madt for TLS/arch_prctl state */

/*
 * 按 tid 在线程表里查找 (找不到返回 NULL)。
 *
 * 用途: 新建线程后需要在它**第一次被调度之前**补齐一些字段 —— 例如 init_proc.c
 * 要给用户线程装上 fd 表与 cwd。这类操作必须与"建线程"原子: 关抢占 -> 建 ->
 * 查找+赋值 -> 开抢占 (期间不阻塞, 所以新线程不可能抢先跑起来)。
 *
 * 注意: 返回的指针在多核下会立刻失效; 阶段 3/4/5 都是单核 + 调用者关着抢占使用。
 * 将来上 SMP 时这个接口要改成"带锁的创建"或让创建者直接拿到 TCB。
 */
struct kthread *sched_find_by_id(uint32_t tid);

/*
 * 主动切换。**进入时自己 cli(), 返回时 IF 仍为 0** —— 不依赖调用方。
 * 允许在 IF=0 的 ISR 上下文里调用 (抢占路径就是这么用的)。
 * 绝不在持有调度器锁时被调用 (调用者必须先释放)。
 */
void schedule(void);

/*
 * 让出 CPU 给同优先级的其他可运行线程。
 * 等价于 intr_save(); schedule(); intr_restore(); —— 保留调用前的 IF,
 * 因此线程上下文与 (IF=0 的) 中断上下文都能安全调用。
 */
void sched_yield(void);

/*
 * 新建内核线程, 从 fn(arg) 开始执行。
 * 返回线程 id (>= KTHREAD_ID_FIRST); 失败 (线程数达 BANIX_THREAD_MAX, 或
 * TCB/内核栈分配失败) 返回 KTHREAD_ID_INVALID。**绝不返回 KTHREAD_ID_IDLE**。
 */
uint32_t kthread_create(const char *name, void (*fn)(void *), void *arg);

/*
 * clone 语义: 父线程继续执行, 子线程从 fn(arg) 开始并发执行。
 *
 * 为什么不是"栈拷贝 fork": 要让子线程在父线程**同一个调用点**以返回值 0 返回,
 * 必须拷贝父线程的内核栈并修补拷贝栈里保存的 RAX 槽, 而该槽的位置取决于编译器
 * 的溢出决定 —— 脆弱实现, 失败表现为随机错误。"同一个调用点返回两次"的语义在
 * 阶段 4 的用户态 fork 里才是自然的 (子进程在用户态恢复, 内核侧只需构造 iretq 帧)。
 * 参数与返回值同 kthread_create。
 */
uint32_t kthread_clone(const char *name, void (*fn)(void *), void *arg);

/*
 * 阶段 4: 新建一个**用户态**线程。
 *
 *   vs        该线程自己的地址空间 (已 vspace_create_user 并装好程序);
 *             **必须非 NULL** —— 内核态线程请用 kthread_create。
 *   entry     用户态入口虚拟地址 (e_entry 或 .bex 的 entry)
 *   stack_top 用户栈顶虚拟地址 (栈向下生长)
 *
 * 实现要点: 与 kthread_create 走**同一条**伪造帧路径 (着陆点仍是
 * kthread_entry_trampoline), 只是额外把 vs/entry/stack_top 写进 TCB;
 * kthread_start() 发现 vspace != NULL 时会改走 user_enter(entry, stack_top)
 * 而不是调用 fn —— 也就是说用户态线程没有内核入口函数, fn 必须为 NULL。
 *
 * 返回线程 id; 失败返回 KTHREAD_ID_INVALID (参数非法/线程数达上限/分配失败)。
 * reapable 语义同 kthread_create (false: 由调用者 kthread_join 回收)。
 */
uint32_t kthread_create_user(const char *name, uint64_t entry, uint64_t stack_top,
                             struct vspace *vs);

/*
 * 阶段 7: 新建一个**由 fork 产生**的用户态线程。
 *
 * 与 kthread_create_user 的唯一区别, 也正是 fork 的全部难点:
 *   - kthread_create_user 让子线程从**用户态入口** entry 开始执行 (一个全新的程序);
 *   - 本函数让子线程在**父进程的同一调用点**恢复 —— 它用 parent_regs (父进程被
 *     int $0x80 中断时保存的完整现场) 构造子线程的初始 iretq 帧, 并把帧里的
 *     **rax 改成 0**。于是从用户态看: 父子都"从 fork() 返回", 父拿到子 tid、子拿到 0。
 *
 * 实现要点 (与 kthread_create_user 共用"伪造帧 + 蹦床"的思路):
 *   1. 在子线程的内核栈上放一份 struct regs 副本 (rax = 0);
 *   2. 初始 rsp 指向一个**新的汇编蹦床** (fork_child_entry), 它把帧地址交给
 *      user_enter_frame() 后不再返回;
 *   3. vs 由调用方 (fork.c) 事先 vspace_clone_user 好, fds/cwd 用 sched_find_by_id
 *      在关抢占的窗口里补上 (与 init_proc.c 对 init 的做法完全一致)。
 *
 * 【为什么不在内核态做"栈拷贝 fork"】见 kthread_clone 上方那段说明: 修补拷贝栈里
 * 保存的 RAX 槽依赖编译器的溢出决定, 是脆弱实现。用户态 fork 只需要构造 iretq 帧,
 * 不需要拷内核栈 —— 这是 UNIX 的做法, 也是本函数存在的原因。
 *
 * 返回线程 id; 失败返回 KTHREAD_ID_INVALID。
 * reapable = false: **必须由父进程 wait 回收**, 不能交给 idle —— 否则父进程的
 * SYS_wait 可能去动一个已经释放的 TCB (见上面 reapable 字段的说明)。
 */
uint32_t kthread_create_user_forked(const char *name, const struct regs *parent_regs,
                                    struct vspace *vs);

/*
 * 等待目标线程退出, 回收其内核栈 (stack_owned 为真时) 与 TCB。
 * 返回值: 0 = 成功 (exit_code 非 NULL 时写入目标退出码);
 *         BANIX_EINVAL = tid 是自己 (自 join 必然死锁);
 *         BANIX_ENOENT = tid 是 KTHREAD_ID_IDLE / KTHREAD_ID_INVALID / 不存在 / 已被 join。
 * 注意这些宏**本身就是负数** (error.h: BANIX_EINVAL == -5, BANIX_ENOENT == -2),
 * 返回时直接 `return BANIX_ENOENT;`, 比较时也用宏本身 —— 不要写成 `-BANIX_ENOENT`,
 * 那等于 +2, 断言会永远失败。
 * 只释放**目标**的栈与 TCB, 与调用者自己的 stack_owned 无关 (boot 线程
 * stack_owned=false, 仍然可以正常 join 别人)。
 */
int kthread_join(uint32_t tid, int *exit_code);

/*
 * 阶段 7: 把 parent_id == 指定值 的**僵尸**子线程标成 reapable, 交给 idle 回收。
 *
 * 为什么必须有它: fork 出来的子线程 reapable = false (必须由父 wait 回收, 否则
 * 父的 SYS_wait 会去动已释放的 TCB)。但如果**父进程先死**, 那些僵尸就再也没人
 * 回收了 —— 每次这样的退出泄漏一个 TCB + 内核栈。
 *
 * 由 src/kernel/reap.c 在回收父线程时调用 (踢掉父的"等孩子"责任, 与
 * driver_reap_owner 同属"被回收者的资源要有人接手"这一类)。
 *
 * 只动 **KT_DEAD** 的子线程: 活着的子进程绝不受影响 (它们会继续跑, 并成为
 * 无父进程 —— getppid 返回 0)。
 * 返回被改动的线程数 (诊断用)。
 */
uint32_t sched_orphan_children(uint32_t parent_id);

/*
 * 阶段 7: 找到并**回收**自己 (parent_id) 的一个已退出的子进程。
 *
 *   返回被回收子进程的 pid (> 0), 并把它的退出码写进 *exit_code_out (可为 NULL);
 *   没有符合条件的僵尸 -> 返回 0 (调用方据此决定"阻塞等待"还是"ECHILD")。
 *
 * 【为什么必须由 sched.c 做"找 + 收", 而不是让调用方自己来】
 *   - `sched_find_by_id()` 返回的**指针**在关抢占之前就可能失效 (单核下被抢占后
 *     那个 TCB 可能已被别的路径回收) —— 拿着它去收就是 UAF;
 *   - 回收要释放内核栈与 TCB, 那是调度器的私事, 只有它知道正确的时机与锁序
 *     (与 kthread_join 走同一套纪律)。
 *   所以本函数在调度器锁内一次性完成"判定 + 摘链 + 标记", **返回值不带任何指针**。
 *
 * 只回收 `parent_id` 匹配的**僵尸** (state == KT_DEAD 且未被回收); 活着的子进程
 * 绝不会被碰。fork 出来的子进程 reapable=false, 正因如此才必须由父进程回收
 * (见 struct kthread 里 reapable 字段的说明)。
 *
 * SYS_wait(251) 的实现 (proc.c) 就建立在它之上: 先调本函数, 拿到 0 才去
 * wait_children_wq 上阻塞, 醒来再调一次。
 */
uint32_t sched_take_dead_child(uint32_t parent_id, int *exit_code_out);

/*
 * 结束当前线程。标记 KT_DEAD, 唤醒 join 者, 然后 schedule() 永不返回。
 * **绝不释放自己正在使用的栈** —— 栈与 TCB 由 join 者或 idle 的回收循环释放。
 */
void kthread_exit(int code) __attribute__((noreturn));

/*
 * per-thread syscall 栈溢出处理入口 (arch/x86_64/syscall_entry.S 在栈底哨兵被改写后调用)。
 * 尺寸与哨兵魔数见 include/kernel/syscall_stack.h; 实现见 sched.c。
 * 约定: 调用前入口已把 %rsp 换到早期静态栈 (per-thread 栈已不可用)。
 * **永不返回**: 打印诊断后显式终止当前线程 (退出码 139), 绝不在被写坏的栈上继续。
 */
void linux_syscall_stack_overflow(uint64_t stack_base, uint64_t stack_top,
                                  uint64_t expected, uint64_t actual)
    __attribute__((noreturn));

/*
 * 由 timer.c 的 tick 钩子调用 (timer_set_tick_hook, 见 timer.h:44), 参数是
 * **自增之后**的 tick 数。内部按三段执行, 顺序与受控关系不可调换:
 *   (1) 唤醒到期睡眠者 —— 与抢占开关无关, 永远执行。若把它放进开关之后,
 *       wait_event_timeout 的超时在 preempt-off 下将永不触发;
 *   (2) 空闲让出 —— 与抢占开关无关: current 是 idle 且运行队列非空就置
 *       need_resched。否则 idle 在 hlt, 被唤醒的线程永远没机会跑;
 *   (3) 时间片记账与抢占 —— 受 sched_set_preemption() 控制。
 * 本函数只在定时器 ISR 里被调用 (IF=0)。
 */
void sched_tick(uint64_t now_ticks);

/*
 * 抢占点查询: isr_dispatch() 在 irq_eoi() **之后**调用它, 为真则 schedule()。
 *
 * 为什么必须在 EOI 之后: 若在 EOI 之前切走, EOI 没发出去, 而本线程在恢复前
 * 定时器中断再也不会来 —— 表现为时间停摆。查询带清除语义 (读后清标志)。
 *
 * 注意: 不 EOI 的路径 (0xFF LAPIC 伪中断, isr.S 的 isr_spurious 只有一条 iretq)
 * **不做** resched 检查, 由下一次 tick 补上。
 */
int sched_need_resched(void);

/*
 * 运行期抢占开关 (不需要重新编译就能做反向验证)。
 *   enabled=0: 关掉"时间片耗尽即抢占", 但 (1)(2) 两段照常工作 ——
 *              主动 sched_yield() 仍然生效, 睡眠唤醒仍会入队。
 */
void sched_set_preemption(int enabled);
int  sched_preemption_enabled(void);

/* 给当前线程设置睡眠唤醒截止 tick (0 = 无截止)。由 waitqueue 的阻塞路径调用。 */
void sched_set_wake_deadline(uint64_t tick);

/* 本线程的不透明标识, 供 waitqueue 回填 wait_node.token。NULL 表示不在线程上下文。 */
void *sched_current_token(void);

/* 诊断: 打印全部线程的状态/名字/id/累计 tick。可在 panic 前调用 (只读, 不改状态)。 */
void sched_dump(void);

/* 当前存活线程数 (含 idle 与 boot)。 */
uint32_t sched_thread_count(void);

/* ---------------------------------------------------------------------------
 * 由 switch.S 提供 / 供 switch.S 调用 —— 帧契约见下
 * ---------------------------------------------------------------------------
 *
 * context_switch(prev, next): 保存 prev 的上下文到 prev->rsp, 从 next->rsp 恢复。
 * 保存内容 (即 next->rsp 指向的一段栈内存, 自低向高):
 *
 *      r15, r14, r13, r12, rbx, rbp, rflags, retaddr
 *
 * 也就是说: 先 pop 6 个 callee-saved 寄存器, 再 popfq, 最后 ret。
 * RFLAGS 入帧是必须的 —— 本函数不能只靠 CPU 的 IF 状态传递上下文: 一个在 IF=1
 * 下主动让出的线程, 若恢复后带着"另一线程在 ISR 里被抢占时的 IF=0"继续跑,
 * 中断会被意外长期关闭。popfq 放在所有 GPR 之后, 把开关中断的窗口压到最小。
 *
 * 新线程的伪造帧 (唯一允许手工构造帧的地方, 由 sched.c 的线程创建路径构造):
 *      stack_top = align_down_16(stack_base + stack_size)
 *      frame_base = stack_top - 8 - 8*8
 *      [frame_base + 0*8] = r15    = 0
 *      [frame_base + 1*8] = r14    = 0
 *      [frame_base + 2*8] = r13    = 0
 *      [frame_base + 3*8] = r12    = 0
 *      [frame_base + 4*8] = rbx    = 0
 *      [frame_base + 5*8] = rbp    = 0
 *      [frame_base + 6*8] = rflags = 0x202   (IF | 保留位1, 开中断)
 *      [frame_base + 7*8] = retaddr = kthread_entry_trampoline
 *      kthread->rsp = frame_base
 * 6 次 pop + popfq + ret 共 64 字节, 因此进入 trampoline 时 RSP = stack_top - 8,
 * 即 ≡ 8 (mod 16) —— 等价于一次正常 call 的入口对齐。
 */
void context_switch(struct kthread *prev, struct kthread *next);

/*
 * switch.S 里的新线程着陆点。它只做两件事: 对齐栈 (SysV ABI 要求 call 前 RSP
 * 16 字节对齐, 而进入时 RSP ≡ 8 mod 16) 然后 call kthread_start。
 * 它**不读取任何结构体字段** —— 需要的信息一律由 kthread_start 从 sched_current() 取,
 * 从而 asm 与 TCB 布局完全解耦。
 */
void kthread_entry_trampoline(void);

/*
 * 新线程的第一个 C 函数 (由 kthread_entry_trampoline 调用)。
 * 阶段 4 会在这里插入"若 me->vspace != NULL 则 user_enter(...)"的分支。
 */
void kthread_start(void) __attribute__((noreturn));

#endif /* BANIX_KERNEL_SCHED_H */
