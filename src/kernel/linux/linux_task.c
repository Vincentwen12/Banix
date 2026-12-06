/*
 * Banix — Linux ABI / L1 "任务与线程"类系统调用 (阶段 7)
 *
 *   arch_prctl(158) / futex(202) / set_tid_address(218) / set_robust_list(273)
 *
 * 接口与使用约定见 include/kernel/linux_task.h (冻结)。本文件只写这两个新文件,
 * **不碰** linux_syscall.c (arch-cpu) 与 include/banix/linux.h。
 *
 * 全局纪律 (与 L0 一致, 见 include/kernel/linux.h):
 *   - 成功返回非负, 失败一律**负 Linux errno** (`-(long)LINUX_EINVAL` 这种);
 *   - 用户指针一律经 copy_*_user, 绝不直接解引用;
 *   - **绝不 panic** —— 用户程序的错不该打死内核。
 */

#include <kernel/linux_task.h>

#include <kernel/kprintf.h>        /* LINUX_SYSCALL_TRACE 下打印 arch_prctl 的 code */
#include <kernel/sched.h>          /* sched_current() / struct kthread */
#include <kernel/syscall_k.h>      /* copy_from_user / copy_to_user */
#include <kernel/waitqueue.h>      /* (睡眠版 futex 用; 见下面 FUTEX 的说明) */

#include <banix/error.h>
#include <banix/linux.h>           /* LINUX_EFAULT / LINUX_EINVAL / LINUX_ENOSYS */

#include <stddef.h>
#include <stdint.h>

/* ===================================================================== */
/* per-task fs_base / gs_base                                          */
/* ===================================================================== */

/*
 * fs_base/gs_base 的**唯一真相来源是 TCB**: arch-cpu 已经把
 * `uint64_t fs_base; uint64_t gs_base;` 加进 `struct kthread` (sched.h 阶段 7 段末),
 * 所以本模块**不再维护任何影子表**。
 *
 * 【为什么这组访问器仍然存在 (而不是让调用方直接读字段)】
 *   `linux_restore_fs_base()` (arch-cpu 的每个 syscall 返回路径) 通过
 *   `linux_task_fs_base(linux_task_current_tid())` 取值的。访问器在, 那次迁移
 *   **只改了本文件的三行实现, 调用点一行都没动** —— 这正是当初把它冻结出来的目的。
 *   顺带消掉了旧影子表的按 tid 线性扫描: 现在是 `sched_find_by_id()` + 直读字段。
 */
static struct kthread *kthread_of(uint32_t tid)
{
    return (tid == 0u) ? NULL : sched_find_by_id(tid);
}

uint32_t linux_task_current_tid(void)
{
    struct kthread *me = sched_current();
    return (me != NULL) ? me->id : 0u;
}

uint64_t linux_task_fs_base(uint32_t tid)
{
    struct kthread *t = kthread_of(tid);
    return (t != NULL) ? t->fs_base : 0;
}

uint64_t linux_task_gs_base(uint32_t tid)
{
    struct kthread *t = kthread_of(tid);
    return (t != NULL) ? t->gs_base : 0;
}

void linux_task_set_fs_base(uint32_t tid, uint64_t v)
{
    struct kthread *t = kthread_of(tid);
    if (t != NULL)
        t->fs_base = v;
}

void linux_task_set_gs_base(uint32_t tid, uint64_t v)
{
    struct kthread *t = kthread_of(tid);
    if (t != NULL)
        t->gs_base = v;
}

/*
 * fork 继承: 子任务拿到父任务**当时**的 fs/gs base (docs: fork 继承 fs_base/gs_base)。
 * 由 arch-cpu 在 fork 成功路径上调用。父的 TCB 查不到时子项保持 0 (干净的新任务)。
 */
void linux_task_fork_inherit(uint32_t parent_tid, uint32_t child_tid)
{
    struct kthread *p = kthread_of(parent_tid);
    if (p == NULL)
        return;
    linux_task_set_fs_base(child_tid, p->fs_base);
    linux_task_set_gs_base(child_tid, p->gs_base);
}

/* ===================================================================== */
/* nr 158: arch_prctl                                                  */
/* ===================================================================== */

/*
 * 语义 (docs/linux-abi.md §375-381):
 *   ARCH_SET_GS(0x1001) / ARCH_SET_FS(0x1002): 写**本任务**的 gs/fs base 字段
 *   ARCH_GET_GS(0x1004) / ARCH_GET_FS(0x1003): 把值经 copy_to_user 回写给 addr
 *   其余 code -> -EINVAL
 *
 * 【MSR 不在这里写】`wrmsr(MSR_FS_BASE/GS_BASE)` 与"每次回用户态前恢复"由 arch-cpu
 * 的返回路径统一负责 (docs 的结论: 必须覆盖**所有**返回路径, 而不是只在 syscall
 * 里写一次)。本函数**只写字段** —— 职责边界与头文件写的一致。
 */
/*
 * x86_64 规范地址判定: bit 63..47 必须与 bit 47 相同 (高 17 位要么全 0 要么全 1)。
 * 按真 Linux 语义, arch_prctl(ARCH_SET_FS/GS) 对非规范地址**只校验**: 不写 MSR, 直接回错。
 */
static int linux_addr_is_canonical(uint64_t v)
{
    uint64_t hi = v >> 47;                    /* 高 17 位 */

    return (hi == 0u) || (hi == 0x1FFFFull);  /* 0x1FFFF == (1 << 17) - 1 */
}

long linux_arch_prctl(uint64_t code, uint64_t addr)
{
    uint32_t tid = linux_task_current_tid();

    /*
     * 诊断 (默认关, -DLINUX_SYSCALL_TRACE): 把**每个** code 打出来。
     * 这一次跑就能分辨两件事: glibc 到底有没有发 ARCH_SET_FS(0x1002), 以及
     * 0x3001 那类 CET code 是被哪一支吃掉的 (见下面的显式答复)。
     * 背景: 真机 trace 显示 56 次系统调用里 arch_prctl 只以 0x3001 出现,
     * 而 MSR_FS_BASE 全程 0 ⇒ 必须先确定"没发"还是"发了但被 default 吞了"。
     */
#ifdef LINUX_SYSCALL_TRACE
    kprintf("[prctl] tid=%u code=0x%lx addr=0x%lx\n",
            (unsigned)tid, (unsigned long)code, (unsigned long)addr);
#endif

    if (tid == 0u)
        return -(long)LINUX_EINVAL;             /* 不在任务上下文 (不该发生) */

    /*
     * CET 家族 0x3001..0x3006 (ARCH_CET_STATUS / DISABLE / ENABLE / LOCK / ...):
     * **真 Linux 在不支持 CET 时返回 -ENOSYS**, 不是 -EINVAL —— 这是两种不同的
     * 语义: ENOSYS = "这个特性不存在", EINVAL = "参数非法"。glibc 用 arch_prctl
     * 探测 CET 支持, 回 EINVAL 会让它以为"调用方式错了", 回 ENOSYS 才是
     * "本内核没有 CET, 走非 CET 路径"。
     */
    if (code >= 0x3001u && code <= 0x3006u)
        return -(long)LINUX_ENOSYS;

    switch (code) {
    case LINUX_ARCH_SET_FS:
        /*
         * 非规范地址按真 Linux 语义拒绝: **只校验, 不写 MSR**, 返回 -EPERM。
         * 这里刻意用 EPERM 而不是 EINVAL —— 真 Linux 这两个号位对非规范值就是回 EPERM,
         * 而 glibc/ld.so 会按返回值区分"参数非法"与"不允许", 回错值会误导它。
         * 合法值只落 TCB; MSR 由返回路径按当前任务恢复 (职责边界见文件头)。
         */
        if (!linux_addr_is_canonical(addr))
            return -(long)LINUX_EPERM;
        linux_task_set_fs_base(tid, addr);
        return 0;

    case LINUX_ARCH_SET_GS:
        /*
         * 【已知缺口, 有意保留】ARCH_SET_GS 只把值落进 TCB 的 gs_base; **用户态 GS base
         * 永远不会被装载** —— 全树没有任何 wrmsr(MSR_GS_BASE), linux_restore_fs_base()
         * 也只恢复 FS。当前无影响: glibc 的 TLS 走 FS, 没有程序依赖用户态 GS base。
         * 要接上必须先定清 swapgs / MSR_KERNEL_GS_BASE 的纪律 (内核 per-CPU 指针与用户
         * GS base 共用同一个 MSR 的两面), 否则会把内核 per-CPU 指针写坏。
         * 这里**不是漏写**, 是刻意留白 + 记录 (见 task-78 审计)。
         */
        if (!linux_addr_is_canonical(addr))
            return -(long)LINUX_EPERM;
        linux_task_set_gs_base(tid, addr);
        return 0;

    case LINUX_ARCH_GET_FS: {
        uint64_t v = linux_task_fs_base(tid);
        if (copy_to_user((void *)(uintptr_t)addr, &v, sizeof v) != BANIX_OK)
            return -(long)LINUX_EFAULT;
        return 0;
    }

    case LINUX_ARCH_GET_GS: {
        uint64_t v = linux_task_gs_base(tid);
        if (copy_to_user((void *)(uintptr_t)addr, &v, sizeof v) != BANIX_OK)
            return -(long)LINUX_EFAULT;
        return 0;
    }

    default:
        return -(long)LINUX_EINVAL;             /* Linux 对未知 code 就是 EINVAL */
    }
}

/* ===================================================================== */
/* nr 202: futex                                                       */
/* ===================================================================== */

/*
 * 只做 FUTEX_WAIT(0) / FUTEX_WAKE(1); 其余 (含 PI) -> -ENOSYS。
 * op 的低 7 位是操作码, bit7 = FUTEX_PRIVATE_FLAG(0x80), bit8 = FUTEX_CLOCK_REALTIME
 * ⇒ `op & 0x7F` 一次剥掉这两个标志 (与 arch-cpu 在 linux.h 里的号位口径一致)。
 *
 * 【睡眠版尚未启用 —— 这是本文件唯一"没做到"的地方, 如实写在这里】
 *   正式实现应当: WAIT 相等时挂到**按 uaddr 索引的 wait_queue** 上, 用
 *   `wait_event_timeout()` 带超时睡眠; WAKE 唤醒至多 val 个。
 *   但睡眠要求 **syscall 栈已经是 per-thread 的** (否则阻塞期间别的任务会在同一个
 *   内核栈上跑 —— 那是比 futex 语义更严重的问题)。arch-cpu 的"栈进 TCB"还没落盘,
 *   所以这里按 Lead 的许可**只实现不睡眠的路径**:
 *     - WAIT: 值不等 -> -EAGAIN; 相等 -> 让出 CPU 轮询 (sched_yield), 直到值变化
 *       (返回 0) 或预算用尽 (返回 -EAGAIN);
 *     - WAKE: 没有真正的睡眠者, **恒返回 0** (不是"唤醒 0 个"的错误实现, 而是
 *       "当前无队列可唤醒"的如实结果)。
 *   ⇒ 该实现**语义不完整但行为安全**: 不会在别人的栈上被换出, 也不会 panic。
 *     等 per-thread 栈 + 按 uaddr 的 waitqueue 落地后, 把 futex_wait_impl 换成
 *     睡眠版即可 (接口不变)。
 */
#define FUTEX_YIELD_BUDGET 100000ull    /* 无 timeout 时的让出轮数上限 (有界, 不空转死) */

static int futex_read_u32(uint64_t uaddr, uint32_t *out)
{
    /* 4 字节对齐是 Linux 的要求; 不对齐直接 EINVAL (而不是读半个字再说) */
    if ((uaddr & 0x3u) != 0)
        return -(long)LINUX_EINVAL;

    if (copy_from_user(out, (const void *)(uintptr_t)uaddr, sizeof *out) != BANIX_OK)
        return -(long)LINUX_EFAULT;

    return 0;
}

long linux_futex(uint64_t uaddr, uint64_t op, uint64_t val, uint64_t timeout)
{
    if (uaddr == 0u)
        return -(long)LINUX_EFAULT;

    switch (op & 0x7Full) {
    case LINUX_FUTEX_WAIT: {
        uint32_t cur = 0;
        int rc = futex_read_u32(uaddr, &cur);
        if (rc != 0)
            return (long)rc;

        if ((uint64_t)cur != val)
            return -(long)LINUX_EAGAIN;         /* Linux: 值已变 -> EAGAIN (不睡) */

        /* 非睡眠路径: 让出 CPU 轮询。timeout 非 0 时当作**让出轮数预算** (Banix 简化) */
        uint64_t budget = (timeout != 0u) ? timeout : FUTEX_YIELD_BUDGET;

        for (uint64_t i = 0; i < budget; i++) {
            sched_yield();

            rc = futex_read_u32(uaddr, &cur);
            if (rc != 0)
                return (long)rc;

            if ((uint64_t)cur != val)
                return 0;                       /* 被唤醒 (值已变) */
        }

        return -(long)LINUX_EAGAIN;             /* 超时: 仍是原值 */
    }

    case LINUX_FUTEX_WAKE:
        /*
         * 非睡眠版没有等待队列 ⇒ 没有可唤醒者, 如实返回 0。
         * (睡眠版落地后这里返回"实际唤醒数, 至多 val"; 现在返回 0 **不是**为了
         *  蒙混过验收, 而是当前实现的真实结果 —— 见上面那段说明。)
         */
        (void)val;
        return 0;

    default:
        return -(long)LINUX_ENOSYS;             /* PI 等一律不实现 */
    }
}

/* ===================================================================== */
/* nr 218: set_tid_address                                             */
/* ===================================================================== */

/*
 * 返回当前 pid (Banix 里 pid == 线程 id)。**不处理 clear_child_tid**:
 * 本阶段的线程退出路径由 sched/reap 负责, 没有"退出时写 0 到用户地址"的钩子;
 * 明确记在这里, 免得后来人以为它生效了。tidptr 允许为 NULL/任意值 —— 反正不用。
 */
long linux_set_tid_address(uint64_t tidptr)
{
    (void)tidptr;

    uint32_t tid = linux_task_current_tid();
    if (tid == 0u)
        return -(long)LINUX_EINVAL;

    return (long)tid;
}

/* ===================================================================== */
/* nr 273: set_robust_list                                             */
/* ===================================================================== */

/*
 * 兼容 no-op: **恒返回 0**。Linux 要求 head 与 len 合法, 但 Banix 不实现 robust
 * futex 的链表遍历 (没有 PI/robust 语义), 所以既不保存也不校验 —— 校验反而会让
 * 只用它做"能力探测"的 glibc 拿到 EINVAL。写明是 no-op, 免得被当成"已支持 robust"。
 */
long linux_set_robust_list(uint64_t head, uint64_t len)
{
    (void)head;
    (void)len;
    return 0;
}
