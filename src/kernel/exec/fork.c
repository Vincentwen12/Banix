/*
 * Banix — SYS_fork (阶段 7 / 号位 28)
 *
 * 语义见 include/banix/syscall.h 的 BANIX_SYS_fork: 子进程在**父进程的同一调用点**
 * 返回 (rax=0), 父进程拿到子 tid; 地址空间与 fd 表都是独立的副本 (急拷贝, 不是 COW)。
 *
 * ---------------------------- 本文件的全部纪律 ----------------------------
 *   * **全有或全无**: 任何一步失败都要把已经建好的东西**逆序**还回去, 绝不留半个
 *     子进程 (与阶段 6 的 SYS_spawn 同一条纪律)。规划顺序刻意做成"先建最外层的
 *     资源、最后才建线程": 因为线程一旦被调度起来, 它就开始用 vspace/fd 表了, 那时
 *     再回收就是 use-after-free。
 *   * **第 6 步必须关抢占**: 子线程在 fds/cwd/parent_id 挂好之前**绝不能**被调度。
 *     做法与 init_proc.c 对 init、proc.c 对 spawn 完全一致 (sched_set_preemption(0)
 *     ... sched_set_preemption(1))。这几个字段的写必须在同一个关抢占窗口内完成。
 *   * **不改 r->rax**: 子进程的 rax=0 由 kthread_create_user_forked() 在构造子线程
 *     iretq 帧时负责。这里若也去改 r->rax, 父进程的返回值就被污染了 (父子会串)。
 *   * **不 join**: fork 不阻塞 (与 spawn 的关键差别), 所以这里没有 kthread_join。
 *     子进程的回收归 SYS_wait(251) (parent_id 由本文件挂上)。
 *   * **reapable=false** 由 sched.c 保证 (fork 出来的孩子必须由父进程 wait 回收);
 *     本文件只负责把 parent_id 挂对。
 */

#include <kernel/exec.h>
#include <kernel/isr.h>          /* struct regs (syscall_regs_fn_t 的现场) */
#include <kernel/kheap.h>
#include <kernel/kprintf.h>
#include <kernel/sched.h>
#include <kernel/syscall_k.h>
#include <kernel/vfs.h>
#include <kernel/vspace.h>

#include <banix/error.h>
#include <banix/syscall.h>

#include <stddef.h>
#include <stdint.h>

/* proc.c 提供 (本文件与 proc.c 之间的内部接口; 不进头文件, 与 proc_init 的惯例一致) */
void     proc_note_fork_child(uint32_t parent, uint32_t child);

/* 本文件导出 (syscall_regs_fn_t 形状); 自带原型, proc.c 也有一份 extern 声明 */
long sys_fork(struct regs *r, uint64_t a0, uint64_t a1, uint64_t a2,
              uint64_t a3, uint64_t a4, uint64_t a5);

/* ===================================================================== */
/* 隔离性证据 (维度审计用)                                                */
/* ===================================================================== */

/*
 * 采集若干 VA 在**父子两侧**的物理页, 打印成审计能提取的 [fork] 行:
 *
 *      [fork] va=0x400000 phys=0x123000 (parent)
 *      [fork] va=0x400000 phys=0x456000 (child)
 *
 * 审计的判据是: 同一个 va 出现**两个不同**的 phys。所以这里有两条硬规则:
 *   1. **只在两侧都映射时才打**。brk 那类页在 fork 时可能还没按需补上, 打出来会
 *      是 phys=0x0, 而 0 会被审计当成"同一个物理页"从而误判 —— 宁可不打。
 *   2. **不伪造**。这是**观测**, 不是断言: 某个 VA 没映射就跳过它。真实性和
 *      "至少有一个 VA 两侧都映射"这两点, 靠选镜像基址 (0x400000, 一定映射) 保证。
 *
 * VA 的选择覆盖三类: 镜像段 (VSPACE_IMAGE_BASE)、用户栈 (初始 %rsp 那一页,
 * 也就是 VSPACE_STACK_TOP - 4096)、brk/heap (0x600000 —— 只在这张映像真的补过
 * 那一页时才打出来)。
 */
/*
 * 观测: 同一个 VA 在父子两侧的物理页必须不同。
 * 打在这里 (克隆成功之后、返回之前) 是因为此时父子两侧都已就绪; 而失败路径上
 * 根本没有"子", 不该打出任何 [fork] 行。
 *
 * 参数刻意**不**加 const: vspace_query() 的签名是 `struct vspace *`, 加 const 就得
 * 在调用点强制去 const —— 那是 -Wcast-qual 明确要抓的东西。
 */
static void fork_dump_isolation(struct vspace *parent_vs, struct vspace *child_vs)
{
    static const uint64_t probe[] = {
        VSPACE_IMAGE_BASE,               /* 镜像基址: 一定映射, 审计的"保底"一对 */
        VSPACE_STACK_TOP - 4096ull,      /* 初始 %rsp 所在的那一页 (栈) */
        0x0000000000600000ull,           /* heap/brk 起点: 未必已映射, 见上面规则 1 */
    };

    for (unsigned i = 0; i < sizeof(probe) / sizeof(probe[0]); i++) {
        uint64_t ppa = 0, pfl = 0;
        uint64_t cpa = 0, cfl = 0;

        if (vspace_query(parent_vs, probe[i], &ppa, &pfl) != BANIX_OK)
            continue;
        if (vspace_query(child_vs, probe[i], &cpa, &cfl) != BANIX_OK)
            continue;

        /* 0 不是合法物理页 -> 当"没映射"处理, 绝不打出 phys=0x0 */
        if (ppa == 0 || cpa == 0)
            continue;

#ifdef BANIX_QUIET_TRACE
/* 安静模式(交互会话): 静默本文件的过程日志 —— 阶段 7 的 [fork] va=/phys= 与 sys_fork
 * 行是**验收取证**用的, 每次外部命令都打很吵。默认(不定义)完全不变, 所以
 * 四维审计里的 fork-phys=covered 照旧成立。代价: 本文件的错误诊断也一并静默。 */
#define kprintf(...) ((void)0)
#endif
        kprintf("[fork] va=0x%lx phys=0x%lx (parent)\n",
                (unsigned long)probe[i], (unsigned long)ppa);
        kprintf("[fork] va=0x%lx phys=0x%lx (child)\n",
                (unsigned long)probe[i], (unsigned long)cpa);
    }
}

/* 数一下子表里实际有几个 fd (仅供日志; 不是"必然 VFS_FD_MAX 个") */
static uint32_t fdtable_count(const struct fdtable *t)
{
    uint32_t n = 0;

    for (int i = 0; i < VFS_FD_MAX; i++) {
        if (t->files[i] != NULL)
            n++;
    }

    return n;
}

/* ===================================================================== */
/* SYS_fork                                                              */
/* ===================================================================== */

long sys_fork(struct regs *r, uint64_t a0, uint64_t a1, uint64_t a2,
              uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;

    if (r == NULL)
        return BANIX_EINVAL;

    /*
     * ---- 1) 父进程必须是一个**用户**进程 ----
     * 纯内核线程没有 vspace: 它没有"用户态现场"可以复制给子进程, 所以明确 -EINVAL
     * (而不是造一个 vspace==NULL 的"子进程", 那会是个到处崩的怪东西)。
     */
    struct kthread *me = sched_current();

    if (me == NULL || me->vspace == NULL)
        return BANIX_EINVAL;

    /* ---- 2) 先建子进程的地址空间 (最外层资源) ---- */
    struct vspace *child_vs = vspace_create_user();

    if (child_vs == NULL)
        return BANIX_ENOMEM;

    /* ---- 3) 克隆地址空间: 逐页急拷贝 -> 父子物理页完全独立 ---- */
    int rc = vspace_clone_user(me->vspace, child_vs);

    if (rc != BANIX_OK) {
        vspace_destroy(child_vs);        /* child_vs 还没交给任何线程, 由这里回收 */
        return rc;
    }

    /*
     * 隔离性的**观测证据**: 同一个 VA 在父子两侧的物理页必须不同。
     * 打在这里 (克隆成功之后、返回之前) 是因为此时父子两侧都已就绪; 而失败路径上
     * 根本没有"子", 不该打出任何 [fork] 行。
     */
    fork_dump_isolation(me->vspace, child_vs);

    /*
     * ---- 4) 子进程的 fd 表: **克隆父的全部 fd** ----
     * 这是 fork 与 spawn 的关键区别 (spawn 只用 dup_stdio 继承 0/1/2):
     * 每个 struct file 与 inode 的引用计数各 +1, 父表 destroy 不影响子表。
     * vfs_fdtable_clone() 内部对"复制到一半失败"已经做了回滚 (见 fd.c), 所以这里
     * 失败时不需要再动任何 refcount, 只销毁这两样还没人见过的资源。
     */
    if (me->fds == NULL) {
        /*
         * 用户进程必然有 fd 表 (init 由内核建、spawn/fork 的孩子都由父进程给)。
         * 真出现 NULL 说明调用方漏了簿记 —— 明确报错, 而不是悄悄给子进程一张空表
         * (那种"fork 出来的孩子静默地没有 fd 0/1/2"极难查)。
         */
        kprintf("sys_fork: parent tid=%u has no fd table\n", (unsigned)me->id);
        vspace_destroy(child_vs);
        return BANIX_EINVAL;
    }

    struct fdtable *child_fds = NULL;

    rc = vfs_fdtable_create(&child_fds);
    if (rc != BANIX_OK) {
        vspace_destroy(child_vs);
        return rc;
    }

    rc = vfs_fdtable_clone(me->fds, child_fds);
    if (rc != BANIX_OK) {
        kprintf("sys_fork: vfs_fdtable_clone() failed (%d)\n", rc);
        vfs_fdtable_destroy(child_fds);   /* 里面已经把 refcount 回滚过了 */
        vspace_destroy(child_vs);
        return rc;
    }

    /*
     * ---- 5) + 6) 建线程, 并在**关抢占**的窗口里把 fds/cwd/parent_id 挂好 ----
     *
     * 为什么整个窗口都要关抢占: 子线程一旦被调度, 它立刻就会用 fds (回去跑用户态
     * 的下一条指令, 可能马上再系统调用) 和 cwd。字段没挂全就让它跑起来 = 随机崩。
     *
     * cwd 的引用也在这个窗口里取: vfs_dentry_get() 没有返回值 (不可能失败), 所以把
     * "取引用"与"赋值"放在一起, 就少一条回滚路径 —— 这也正是 init_proc.c/proc.c 对
     * init/spawn 的做法 (先赋 cwd, 再 get 一份)。
     */
    sched_set_preemption(0);

    uint32_t tid = kthread_create_user_forked("user", r, child_vs);

    if (tid == KTHREAD_ID_INVALID) {
        sched_set_preemption(1);
        vfs_fdtable_destroy(child_fds);
        vspace_destroy(child_vs);
        return BANIX_ENOMEM;
    }

    struct kthread *child = sched_find_by_id(tid);

    if (child == NULL) {
        /*
         * 关抢占下刚建出来的线程不可能查不到。真发生的话**不能**销毁 child_vs/fds
         * —— 那个线程已经存在, 随时可能被调度, 销毁就是 use-after-free。
         * (与 proc.c 的 sys_spawn 同一处置: 保持与既有代码一致, 只报错。)
         */
        sched_set_preemption(1);
        kprintf("sys_fork: created tid=%u but sched_find_by_id() returned NULL\n",
                (unsigned)tid);
        return BANIX_ENOENT;
    }

    child->fds       = child_fds;
    child->cwd       = me->cwd;
    if (me->cwd != NULL)
        vfs_dentry_get(me->cwd);         /* 子进程持一份引用 (不可能失败) */
    child->parent_id = me->id;           /* SYS_wait(251) 靠它认领子进程 */

    sched_set_preemption(1);

    /*
     * 登记"我有一个孩子" —— SYS_wait 用它区分"孩子还活着, 继续等"与
     * "一个孩子都没有 -> ECHILD" (sched_take_dead_child 返回 0 时两者长得一样)。
     */
    proc_note_fork_child(me->id, tid);

    /*
     * ---- S3 真机缺陷记录 (2026-10-06): TLS 基址必须继承 ----------------------
     *
     * linux_task_fork_inherit() **一直存在** (src/kernel/linux/linux_task.c:84,
     * 注释还写着"由 arch-cpu 在 fork 成功路径上调用"), 但**从来没有人调用它** ——
     * 本函数里没有任何 linux_task_* 调用。
     *
     * 后果(机制端到端闭合): 子进程的 `fs_base` 字段保持 0 ⇒ 它第一次从系统调用返回时
     *     linux_restore_fs_base() -> wrmsr(MSR_FS_BASE, linux_task_fs_base(child)) = 0
     * ⇒ glibc 访问 `%fs:负偏移`(errno/TLS) 得到非规范地址。真机读数:
     *     [pf] fault-in cr2=0xffffffffffffff70 err=0x6 rc=-2 -> SIGSEGV
     *     init: bash exited with code 139
     * `cr2 = -0x90` 正是"基址 0 加负偏移"的形状。
     *
     * 为什么 `echo a; echo b` 当时能过: 那两条是 shell builtin, 没碰 TLS;
     * 子进程一旦是 gcc/cc1 这种重 TLS 的动态程序就必炸。
     *
     * 位置: proc_note_fork_child 之后 —— 子线程已建好、fds/cwd/parent_id 已挂全,
     * kthread_of(child_tid) 必定查得到 (该函数对查不到本身是容忍的)。
     */
    {
        extern void linux_task_fork_inherit(uint32_t parent_tid, uint32_t child_tid);

        linux_task_fork_inherit(me->id, tid);
    }

    /*
     * ---- S3 真机缺陷记录 (2026-10-07): program break 状态必须继承 --------------
     *
     * 现象: gcc -c 的最后一步崩在
     *     [uaccess] copy_to_user: fault-in failed page=0x601000 rc=-2 (ENOENT)
     *     [uaccess] copy_to_user: fault-in failed page=0x602000 rc=-2
     *     [uaccess] copy_to_user: fault-in failed page=0x603000 rc=-2
     *     gcc: fatal error: failed to get exit status: Bad address
     * 而**父进程 gcc 自己的堆 VMA 是对的** (同一份诊断日志实测):
     *     [brk] cur=0x600000 new=0x621000 ... base=0x600000
     *     [brk] cur=0x621000 new=0x643000 ... vma_base=0x600000 base=0x600000
     * ⇒ 出错的只能是**子进程**: vspace_clone_user() 把父的**页与 VMA 表**都拷过去了
     *   (所以 0x600000..0x643000 在子进程里有页、有登记), 但 TCB 里的
     *   brk / brk_valid / brk_vma_base **一个都没跟过去** ⇒ 子进程 brk_valid=false
     *   ⇒ 它第一次 brk() 会走 brk_derive() **重新推导**一个 break
     *   (诊断里可见 derive 在 0x600000 / 0x800000 / 0x2200000 之间跳) ⇒ 子进程眼中的
     *   堆与它实际拥有的那段 VMA **错位** ⇒ 落在 VMA 外的堆地址永远补不上页 ⇒ EFAULT。
     *
     * 【为什么必须继承, 而不是让它重新推导】
     * fork 的子进程与父**共享同一份地址空间内容**(写时复制), 堆里已存在的对象
     * (glibc 的 arena / gcc 的池)在父子两边**必须**处在同一地址。break 是**地址空间的
     * 属性**, 不是"每边可以各自推导的偏好"。
     *
     * 位置: 子线程已建好之后 (kthread 查得到), 与上面 TLS 继承并列 —— 两者都是
     * "fork 必须带过去的那几样任务状态"。
     */
    {
        extern struct kthread *sched_find_by_id(uint32_t tid);

        struct kthread *child = sched_find_by_id(tid);

        if (child != NULL) {
            child->brk          = me->brk;
            child->brk_valid    = me->brk_valid;
            child->brk_vma_base = me->brk_vma_base;
        }
    }

    kprintf("sys_fork: parent tid=%u -> child tid=%u (vspace cloned, %u fds)\n",
            (unsigned)me->id, (unsigned)tid, (unsigned)fdtable_count(child_fds));

    /* ---- 7) 父进程返回子 tid; 子进程在 user_enter_frame 里以 rax=0 返回 ---- */
    return (long)tid;
}
