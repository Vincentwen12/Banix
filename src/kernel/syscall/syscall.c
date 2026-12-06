/*
 * Banix — 系统调用分派 (阶段 4)
 *
 * 分工 (见 include/kernel/syscall_k.h 的说明):
 *   arch 层只负责"把 0x80 装成 DPL=3 门 + 把寄存器现场交给本文件";
 *   本文件负责取号/取参/查表/分派/把返回值写回 r->rax;
 *   各子系统用 syscall_register() 挂自己的实现, 阶段 5/6 加调用时不需要改本文件。
 *
 * 号位空间 (include/banix/syscall.h):
 *   [1, 255]   Banix 原生 —— 本表覆盖这一段 (表长 256, 索引 = 号)
 *   [256,511]  预留给 Linux ABI 映射层 —— syscall_register 明确拒绝这一段
 *   250/251    阶段 7 起只剩 **250 (exec_elf)** 是保留位 (恒 ENOSYS);
 *              251 (wait) 已转正, 由 proc.c 注册。
 *
 * 【任何路径都不 panic】用户态随时可能 int $0x80: 未知号/空洞/保留号一律
 * 返回 -BANIX_ENOSYS 让用户去处理, 内核没有理由为此崩掉。
 */

#include <stddef.h>
#include <stdint.h>

#include <banix/error.h>
#include <banix/syscall.h>

#include <kernel/console.h>      /* console_write: write(1/2) 的输出汇 */
#include <kernel/idt.h>          /* idt_register_regs_handler / IDT_VECTOR_SYSCALL */
#include <kernel/isr.h>          /* struct regs */
#include <kernel/kprintf.h>
#include <kernel/paging.h>       /* PTE_USER / PTE_WRITE */
#include <kernel/sched.h>        /* sched_current / sched_yield / kthread_exit */
#include <kernel/signal.h>       /* signal_send */
#include <kernel/syscall_k.h>
#include <kernel/vspace.h>       /* VSPACE_* / vspace_map_range / vspace_query */

/* 阶段 4 出口: 把某个线程的初始 program break 告诉本模块 (见文末说明)。 */
void syscall_set_initial_brk(uint32_t tid, uint64_t brk);

/* ------------------------------- 分派表 ------------------------------- */

#define SYSCALL_TABLE_N (BANIX_SYS_native_max + 1u)     /* 256: 索引 = 号位 */

struct syscall_entry {
    syscall_fn_t fn;        /* NULL = 未注册 (空洞/保留位) */
    const char  *name;      /* 仅诊断用 */
};

/*
 * 阶段 7: 第二张表 —— 用"带寄存器现场"的签名注册的调用 (目前只有 `fork`)。
 *
 * 为什么单开一张表而不是改 syscall_entry: 改签名会牵动全部已验收的实现 (fs/proc/
 * driver/...), 而它们一个都不需要 regs。第二张表把这件事的回归面压成零:
 * 只有注册进这张表的号位才会走 r 感知的调用路径。
 */
struct syscall_regs_entry {
    syscall_regs_fn_t fn;   /* NULL = 未在这张表注册 */
    const char       *name;
};

static struct syscall_entry      g_syscalls[SYSCALL_TABLE_N];
static struct syscall_regs_entry g_syscalls_regs[SYSCALL_TABLE_N];

/* write() 的长度上限 (与 banix/syscall.h 的约定一致) */
#define SYSCALL_WRITE_MAX 4096u

/* 保留位 (已占号但本阶段不实现)。查表为 NULL 就已经返回 ENOSYS,
   这个判定只用于把日志/诊断说得更准。
   阶段 7: 251 (wait) 已转正并由 proc.c 注册, 所以**只剩 250** 是保留位 ——
   这里若还写着 wait, 诊断输出会把一个已实现的调用报成"reserved"。 */
static int syscall_is_reserved(uint32_t nr)
{
    return nr == BANIX_SYS_exec_elf;
}

int syscall_register(uint32_t nr, syscall_fn_t fn, const char *name)
{
    /* 只接受原生段 [1,255]: 明确拒绝 256..511 (Linux ABI 预留) 与 0/超界 */
    if (nr < BANIX_SYS_native_base || nr > BANIX_SYS_native_max)
        return BANIX_EINVAL;
    if (fn == NULL)
        return BANIX_EINVAL;

    g_syscalls[nr].fn = fn;
    g_syscalls[nr].name = name;
    return BANIX_OK;
}

/* 阶段 7: 与 syscall_register 校验完全相同, 只是落到"regs 感知"那张表。 */
int syscall_register_regs(uint32_t nr, syscall_regs_fn_t fn, const char *name)
{
    if (nr < BANIX_SYS_native_base || nr > BANIX_SYS_native_max)
        return BANIX_EINVAL;
    if (fn == NULL)
        return BANIX_EINVAL;

    g_syscalls_regs[nr].fn = fn;
    g_syscalls_regs[nr].name = name;
    return BANIX_OK;
}

/* ------------------------------- 阶段 4 的 7 个实现 ------------------------------- */

/*
 * write(fd, buf, len) -> 实际写入的字节数
 *   fd 只支持 1/2 (控制台/串口; 阶段 5 的 VFS 会接管), 其它 -> -EBADF
 *   len > 4096 -> -EINVAL; buf 非法用户指针 -> -EFAULT
 * 先把整段拷进内核栈缓冲再一次性输出: 这样"指针非法"时**一个字节都不会出去**,
 * 不会出现"前半截打完了才发现后半截 EFAULT"的半个副作用 (配合 uaccess 的先校验后拷贝)。
 */
static long sys_write(uint64_t fd, uint64_t ubuf, uint64_t len,
                      uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a3; (void)a4; (void)a5;

    if (fd != 1u && fd != 2u)
        return BANIX_EBADF;
    if (len > SYSCALL_WRITE_MAX)
        return BANIX_EINVAL;
    if (len == 0u)
        return 0;

    char kbuf[SYSCALL_WRITE_MAX];

    int rc = copy_from_user(kbuf, (const void *)(uintptr_t)ubuf, (size_t)len);
    if (rc != BANIX_OK)
        return (long)rc;

    console_write(kbuf, (size_t)len);
    return (long)len;
}

/* exit(code) -> 不返回; 退出码 = code & 0xff */
static long sys_exit(uint64_t code, uint64_t a1, uint64_t a2,
                     uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;

    kthread_exit((int)(code & 0xffu));
    __builtin_unreachable();
}

/* getpid() -> 当前线程 id */
static long sys_getpid(uint64_t a0, uint64_t a1, uint64_t a2,
                       uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;

    struct kthread *me = sched_current();
    if (me == NULL)
        return BANIX_ENOENT;        /* 不在线程上下文 (理论上不可达) */
    return (long)me->id;
}

/* abi_version() -> BANIX_SYSCALL_ABI_VERSION */
static long sys_abi_version(uint64_t a0, uint64_t a1, uint64_t a2,
                            uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    return (long)BANIX_SYSCALL_ABI_VERSION;
}

/* sched_yield() -> 0 */
static long sys_sched_yield(uint64_t a0, uint64_t a1, uint64_t a2,
                            uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;

    sched_yield();
    return 0;
}

/* kill(tid, sig) -> 0 / -ENOENT (无此线程) / -EINVAL (信号号非法) */
static long sys_kill(uint64_t tid, uint64_t sig, uint64_t a2,
                     uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a2; (void)a3; (void)a4; (void)a5;

    if (tid > 0xffffffffull || sig > 0xffffffffull)
        return BANIX_EINVAL;

    /* signal_send 自己会校验 sig (< BANIX_NSIG) 与 tid 是否存在 */
    return (long)signal_send((uint32_t)tid, (uint32_t)sig);
}

/* ------------------------------- brk ------------------------------- */

/*
 * program break 的状态 (brk / brk_valid / brk_vma_base) **已经搬进 `struct kthread`**
 * (见 sched.h 末尾的阶段 7 / A3 段)。
 *
 * 为什么必须搬: 原来这三项放在本文件一张**按 tid 索引**的小表里, 而 tid 由 sched
 * 复用 ⇒ 新任务会继承旧任务的 break 和 `vma_base`, 最坏的情况是收缩 brk 时去撤销
 * **别人**的 VMA_ANON 登记。每个线程一份才是它的自然归属。
 *
 * 本文件因此**不再持有任何 brk 状态**: 一切经 `sched_current()` 的 TCB 读写, 而
 * `syscall_set_initial_brk(tid, …)` 用 `sched_find_by_id(tid)` 找到目标线程 (签名
 * 不变, 所以调用方 proc.c 的 exec 路径一行都不用改)。
 */

/* 与 elf.c 的 BRK_ALIGN 一致: 镜像末端向上对齐到 2 MiB */
#define BRK_ALIGN        0x200000ull
#define BRK_PAGE         0x1000ull
/* 兜底推导的有界参数: 最多走 64 MiB; 连续 2 MiB 未映射即认为镜像结束 */
#define BRK_DERIVE_MAX_PAGES 16384ull
#define BRK_DERIVE_GAP_PAGES 512ull

static uint64_t align_up_pow2(uint64_t v, uint64_t a)
{
    return (v + (a - 1u)) & ~(a - 1u);
}

/*
 * 未 seed 时的兜底推导: 从 VSPACE_IMAGE_BASE 起向上找"连续映射的镜像区间"的末端,
 * 再按 elf.c 的规则向上对齐到 2 MiB。
 *
 * 为什么要有它: `elf_load()` 算出的 brk_end 通过 syscall_set_initial_brk() 交给我们,
 * 但那是加载器的可选调用。若没人调用, 这里至少给出一个"高于镜像、低于用户栈"的
 * 合理初值 (bounded: 最多 BRK_DERIVE_MAX_PAGES 次页表查询, 只在首次 brk 时做一次)。
 * 一旦加载器调用了 setter, 这条路径就不会被走到。
 */
static uint64_t brk_derive(struct vspace *vs)
{
    uint64_t last_end = 0;
    uint64_t gap = 0;
    uint64_t seen = 0;

    if (vs == NULL)
        return 0;

    for (uint64_t page = 0; page < BRK_DERIVE_MAX_PAGES; page++) {
        uint64_t va = VSPACE_IMAGE_BASE + page * BRK_PAGE;
        uint64_t pa = 0;
        uint64_t flags = 0;

        if (va >= VSPACE_STACK_TOP)
            break;

        if (vspace_query(vs, va, &pa, &flags) == BANIX_OK) {
            last_end = va + BRK_PAGE;
            gap = 0;
            seen++;
        } else if (seen != 0u) {
            gap++;
            if (gap >= BRK_DERIVE_GAP_PAGES)
                break;
        }
    }

    if (seen == 0u || last_end == 0u)
        return 0;

    uint64_t brk = align_up_pow2(last_end, BRK_ALIGN);
    if (brk >= VSPACE_STACK_TOP)
        return 0;

    return brk;
}

/*
 * 把某个线程的初始 break 告诉本模块。由加载器 (init_proc.c) 在
 * kthread_create_user() 成功后调用: `syscall_set_initial_brk(tid, img.brk_end);`
 *
 * A3 之后状态在 TCB 里, 所以这里要**按 tid 找到目标线程**。签名保持不变 ⇒ 调用方
 * (exec 侧) 一行都不用改; 找不到 (tid 已回收/非法) 时安静地什么也不做 —— 这个
 * setter 的契约本来就是"尽力告知", 没有错误码可返回。
 */
void syscall_set_initial_brk(uint32_t tid, uint64_t brk)
{
    struct kthread *t = sched_find_by_id(tid);

    if (t == NULL)
        return;

    t->brk          = brk;
    t->brk_valid    = true;
    t->brk_vma_base = 0;            /* 新映像: 还没有惰性登记 */
}

/*
 * brk(new_brk) -> 新的 program break
 *   new_brk == 0   仅查询
 *   增大           **只登记 VMA_ANON (惰性)**, 不再预映射页; 页由首次访问的 #PF
 *                  经 vspace_fault_in 补 (pmm 保证新页清零 -> 读未写的堆得到 0)。
 *                  登记失败 (表满/重叠) -> -ENOMEM, 且 break 保持不变。
 *   缩小           **只移动指针 + 把登记缩回去**: 既不 unmap 也不回收 —— 用户程序
 *                  不得假设缩小后的地址还能被重新分配 (阶段 5 的正式语义)。
 *                  已经映射过的页留在页表里 (再访问仍然成功, 只是不再属于堆区),
 *                  这与"不 unmap"是同一件事的两个说法。
 *   越界/撞栈      -ENOMEM
 * break 的"精确值"按请求值记 (允许非页对齐), 登记范围向上取整到页。
 *
 * 【阶段 7 为什么改成惰性】预映射让 `demand` 场景测不出任何东西: brk 抬高后页已经
 * 在页表里, 用户 "touch" 根本不产生 #PF, `[pf] faults=0` —— 那条断言正是为抓这种
 * 假绿而设的。惰性之后 "访问未映射的堆页" 成为一个可恢复事件 (补页), 也让将来的
 * COW/换出有地方落脚。
 */
static long sys_brk(uint64_t new_brk, uint64_t a1, uint64_t a2,
                    uint64_t a3, uint64_t a4, uint64_t a5)
{
    const uint64_t anon_flags = PTE_USER | PTE_WRITE;   /* 与旧的预映射 flags 一致 */

    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;

    struct kthread *me = sched_current();
    if (me == NULL || me->vspace == NULL)
        return BANIX_EFAULT;        /* 纯内核线程没有 program break */

    /* A3: 状态在 TCB 里 (不再按 tid 查表, 也就没有"tid 越界"这条错误路径) */
    if (!me->brk_valid) {
        uint64_t init = brk_derive(me->vspace);
        if (init == 0u)
            return BANIX_ENOMEM;    /* 推导不出 (没有镜像) —— 明确失败 */
        me->brk_valid    = true;
        me->brk          = init;
        me->brk_vma_base = 0;
    }

    uint64_t cur = me->brk;

    if (new_brk == 0u)
        return (long)cur;

    /*
     * 用户栈区 (VMA_STACK) 从 VSPACE_STACK_TOP 向下跨 VSPACE_STACK_MAX: break 不得
     * 越过栈区底。惰性化之前这里按"已预映射的 8 页"算; 现在栈的合法范围是整段
     * 64 KiB, 所以边界也跟着用 VSPACE_STACK_MAX (否则 brk 会伸进栈的 VMA 里, 被
     * vspace_vma_add 以 EEXIST 拒掉 —— 那也能挡住, 但报错点会晚一步、含义也更绕)。
     */
    uint64_t stack_bottom = VSPACE_STACK_TOP - VSPACE_STACK_MAX;

    if (new_brk < VSPACE_MIN_ADDR || new_brk >= VSPACE_USER_TOP)
        return BANIX_ENOMEM;
    if (new_brk >= stack_bottom)
        return BANIX_ENOMEM;        /* 与用户栈相撞 */

    if (new_brk < cur) {
        /*
         * 缩小: 移动指针 **并把 [new_end, old_end) 的物理页真正归还**。
         *
         * 旧实现只撤 VMA 登记、不 unmap 不还页 (就是上面那句原注释), 于是"长跑 + 反复
         * trim"的进程永不归还物理页。现在走 vspace_munmap(): 逐页 unmap + 归还 PMM +
         * 刷 TLB + 精确裁剪登记。安全性已按盘上代码核实 (不是照抄 vspace.h 的注释 ——
         * 那段"只覆盖 VMA 一部分就整条撤销"的描述是**修复前**的, 已经过期):
         *   vspace.c:1184 把区间原样交给 unmap_free_range(:840, 只释放 [start,end) 的页)
         *   与 drop_vmas_in_range(:855-901, 把 VMA 拆成左残段 [s,start) / 右残段 [end,e))
         * ⇒ 对 VMA [base,old_end) 撤后缀后, 左残段 [base,new_end) 仍然登记, **下面的
         *   活堆页一个都不会被释放** (这正是改前必须确认的那条)。
         *
         * 页对齐: new_end/old_end 都是 align_up_pow2(..., BRK_PAGE) 的结果 ⇒ 满足
         * vspace_munmap 的 "start 页对齐 + 长度整页" 契约; 含 new_brk 的那一页因向上
         * 取整而保留, 不页对齐的尾部不动 (Linux 语义)。
         *
         * 语义变化 (POSIX, 有意): 收缩后再增长读到 0 页而不是旧内容 —— glibc 不依赖旧
         * 内容; 依赖它的用例会红, 那正是要暴露的 (phase7 demand 场景连带验证)。
         */
        uint64_t new_end = align_up_pow2(new_brk, BRK_PAGE);
        uint64_t old_end = align_up_pow2(cur, BRK_PAGE);

        if (new_end < old_end && me->brk_vma_base != 0u) {
            const uint64_t base = me->brk_vma_base;

            if (new_end <= base) {
                /*
                 * 缩到区间起点以下: 登记与**全部页**一起还掉, 下次增长重新登记。
                 * 用 munmap 而不是 vspace_vma_remove: 后者只撤登记, 页会漏在页表里。
                 * 只有确实撤掉了才清 vma_base —— 否则留着旧登记却以为没有了, 下次增长
                 * 会加一段与旧登记重叠的区间 (EEXIST -> ENOMEM)。
                 */
                if (vspace_munmap(me->vspace, base, (size_t)(old_end - base)) == BANIX_OK)
                    me->brk_vma_base = 0;
            } else if (vspace_munmap(me->vspace, new_end,
                                     (size_t)(old_end - new_end)) != BANIX_OK) {
                /* brk 保持不动。注意 vspace_munmap 非原子: 已还的页不会恢复。 */
                return BANIX_ENOMEM;
            }
        }
        me->brk = new_brk;
        return (long)new_brk;
    }

    if (new_brk > cur) {
        uint64_t old_end = align_up_pow2(cur, BRK_PAGE);
        uint64_t new_end = align_up_pow2(new_brk, BRK_PAGE);

        if (new_end > old_end) {
            uint64_t base = me->brk_vma_base;

            /*
             * 【2026-10-07 真机缺陷记录: 首次增长的 VMA 从"旧末端"起, 漏掉堆的起始段】
             *
             * 诊断原文 (gcc -c, copy_to_user 补页失败的那三行):
             *   [uaccess] copy_to_user: fault-in failed page=0x601000 rc=-2 (ENOENT)
             *   [uaccess] copy_to_user: fault-in failed page=0x602000 rc=-2
             *   [uaccess] copy_to_user: fault-in failed page=0x603000 rc=-2
             * 0x601000..0x603000 正是 gcc 堆基址 0x600000 往上紧挨的三页, 却不属于
             * 任何 VMA ⇒ 永远补不上页 ⇒ gcc 的 wait4 写 status(0x62a270) 得到 EFAULT ⇒
             *     gcc: fatal error: failed to get exit status: Bad address
             *
             * 原因: 原来 `base = old_end` 用的是**本次调用前的 brk**。只要 brk 先被
             * 查询过、或先收缩过再增长, 堆的起始段 [堆基址, old_end) 就从来没有被登记,
             * 于是那一段是"页表里也没有、VMA 里也没有"的死区。
             *
             * 修法: 首次登记时回到**推导出的堆基址** —— 与上面 :309 的 brk_derive()
             * 是同一处事实来源 (A3: break 状态只在 TCB, 不复制第二套)。
             */
            if (base == 0u) {
                const uint64_t hb = brk_derive(me->vspace);

                base = (hb != 0u && hb < old_end) ? hb : old_end;
            }

            /*
             * 【临时诊断 2026-10-07, 门控 g_banix_verbose】把这次增长的全部数字打出来。
             * 目的: 一次运行分清"VMA 没盖住堆起始段"到底是
             *   (a) brk_derive 推不出基址 (hb==0), 还是
             *   (b) gcc 的 brk 序列让 base 落在 old_end 上 (即它先跳高再回来)。
             * 看到这行就能定案, 不再逐条排除。
             */
            {
                extern int g_banix_verbose;

                if (g_banix_verbose)
                    kprintf("[brk] cur=0x%lx new=0x%lx old_end=0x%lx new_end=0x%lx "
                            "vma_base=0x%lx base=0x%lx derive=0x%lx\n",
                            (unsigned long)cur, (unsigned long)new_brk,
                            (unsigned long)old_end, (unsigned long)new_end,
                            (unsigned long)me->brk_vma_base, (unsigned long)base,
                            (unsigned long)brk_derive(me->vspace));
            }

            /*
             * 撤旧登记: **只有真的登记过才撤** (brk_vma_base != 0)。
             * 首次增长时 base 可能是"推导出的堆基址"(见上), 那一段本来没有 VMA,
             * 去 remove 只会让 vspace_vma_remove 返回错误, 反而把 brk 弄坏。
             */
            if (me->brk_vma_base != 0u && base < old_end) {
                if (vspace_vma_remove(me->vspace, base, old_end) != BANIX_OK)
                    return BANIX_ENOMEM;    /* 状态不变 */
            }

            if (vspace_vma_add(me->vspace, base, new_end, anon_flags, VMA_ANON) != BANIX_OK) {
                /* 回滚登记 (页表本来就没动), break 保持不变 */
                if (base < old_end)
                    (void)vspace_vma_add(me->vspace, base, old_end, anon_flags, VMA_ANON);
                return BANIX_ENOMEM;
            }
            me->brk_vma_base = base;
        }

        me->brk = new_brk;
        return (long)new_brk;
    }

    return (long)cur;
}

/*
 * ---- L1b: program break 的公开包装 (给 Linux ABI 层的 brk(12) 用) ----
 *
 * 为什么需要它: 原生号位 BANIX_SYS_brk 失败时返回**负错误码**, 而 Linux 的 brk(12)
 * 在失败时必须返回**当前 break** 且**不设 errno**。这里只做语义转换, 状态仍然只在
 * TCB 里 (A3: break 状态在 struct kthread; **绝不复制第二套 break**)。
 *
 * 返回: >= 0 = 新的(或查询到的) break; < 0 = BANIX_* 错误码, 同时把当前 break 写进
 * *cur_out (调用方据此实现 Linux 的"失败也返回当前 break")。
 */
long syscall_brk(uint32_t tid, uint64_t new_brk, uint64_t *cur_out)
{
    /* A3: 没有表了 ⇒ 这里不再有"tid 越界"; 找不到线程才是真正的非法输入 */
    if (sched_find_by_id(tid) == NULL)
        return BANIX_EINVAL;

    long r = sys_brk(new_brk, 0u, 0u, 0u, 0u, 0u);

    if (cur_out != NULL) {
        struct kthread *t = sched_find_by_id(tid);

        if (t != NULL)
            *cur_out = t->brk;      /* 失败也回报当前 break (Linux brk 语义) */
    }

    return r;
}

/* ------------------------------- 初始化与分派 ------------------------------- */

void syscall_init(void)
{
    /*
     * 7 个阶段 4 调用。注册失败 (号位非法/fn 为 NULL) 在这里不可能发生,
     * 但仍统计一次, 免得将来有人手滑改了宏却没人发现。
     */
    uint32_t ok = 0;

    if (syscall_register(BANIX_SYS_write,       sys_write,       "write")       == BANIX_OK) ok++;
    if (syscall_register(BANIX_SYS_exit,        sys_exit,        "exit")        == BANIX_OK) ok++;
    if (syscall_register(BANIX_SYS_getpid,      sys_getpid,      "getpid")      == BANIX_OK) ok++;
    if (syscall_register(BANIX_SYS_brk,         sys_brk,         "brk")         == BANIX_OK) ok++;
    if (syscall_register(BANIX_SYS_sched_yield, sys_sched_yield, "sched_yield") == BANIX_OK) ok++;
    if (syscall_register(BANIX_SYS_kill,        sys_kill,        "kill")        == BANIX_OK) ok++;
    if (syscall_register(BANIX_SYS_abi_version, sys_abi_version, "abi_version") == BANIX_OK) ok++;

    /*
     * 0x80 的入口: idt_init() 已经把门装成 DPL=3 的中断门并指向真实桩 isr128
     * (见 idt.h 的向量布局), 所以这里**只需要挂"需要完整寄存器现场"的处理函数**。
     * 用 idt_register_handler(0x80, fn, ctx) 是错的: 那个签名拿不到 struct regs *,
     * 而我们必须把返回值写回 r->rax、并从现场取号与参数。
     * 之前 idt.c 装的兜底处理函数 (打印一行 + rax = -ENOSYS) 会被本调用覆盖。
     */
    idt_register_regs_handler(IDT_VECTOR_SYSCALL, syscall_dispatch);

    kprintf("[syscall] abi=%u registered=%u vector=0x%02x\n",
            (unsigned)BANIX_SYSCALL_ABI_VERSION, (unsigned)ok,
            (unsigned)IDT_VECTOR_SYSCALL);
}

void syscall_dispatch(struct regs *r)
{
    if (r == NULL)
        return;                     /* 防御: 不该发生, 但也绝不 panic */

    uint64_t nr = r->rax;

    /*
     * 未知号 / 空洞 / 保留号 (阶段 7 起只剩 exec_elf=250) 一律 -ENOSYS。
     * 先判上界再查表: 999、1000、256..511 这类号位绝不能越界访问分派表。
     */
    if (nr > BANIX_SYS_native_max) {
        r->rax = (uint64_t)(int64_t)BANIX_ENOSYS;
        return;
    }

    /*
     * 阶段 7: **regs 表优先** —— 只有需要"当前系统调用现场"的实现 (fork) 注册在
     * 那里。它要拿到完整寄存器现场才能给子进程构造 iretq 帧 (子进程在父进程的
     * 同一调用点以 rax=0 恢复)。
     *
     * 顺序说明: 先查 regs 表再查普通表。同一个号两边都注册是被禁止的用法
     * (见 syscall_k.h), 这里只是给出一个确定的行为而不是让它随机。
     */
    if (g_syscalls_regs[nr].fn != NULL) {
        long rret = g_syscalls_regs[nr].fn(r, r->rdi, r->rsi, r->rdx,
                                           r->r10, r->r8, r->r9);
        r->rax = (uint64_t)(int64_t)rret;
        return;
    }

    if (g_syscalls[nr].fn == NULL) {
        r->rax = (uint64_t)(int64_t)BANIX_ENOSYS;
        return;
    }

    /* 参数顺序按 ABI: a0=%rdi a1=%rsi a2=%rdx a3=%r10 a4=%r8 a5=%r9 */
    long ret = g_syscalls[nr].fn(r->rdi, r->rsi, r->rdx, r->r10, r->r8, r->r9);

    r->rax = (uint64_t)(int64_t)ret;
}

void syscall_dump(void)
{
    uint32_t n = 0;

    /* 表本身就是按号位排列的: 顺序遍历即"按号排序" */
    for (uint32_t nr = BANIX_SYS_native_base; nr <= BANIX_SYS_native_max; nr++) {
        if (g_syscalls_regs[nr].fn != NULL) {
            kprintf("[syscall] nr=%u  %s  (regs)\n", (unsigned)nr,
                    (g_syscalls_regs[nr].name != NULL) ? g_syscalls_regs[nr].name
                                                       : "(unnamed)");
            n++;
            continue;
        }
        if (g_syscalls[nr].fn == NULL) {
            if (syscall_is_reserved(nr))
                kprintf("[syscall] nr=%u  %s  (reserved -> ENOSYS)\n",
                        (unsigned)nr, "reserved");
            continue;
        }
        kprintf("[syscall] nr=%u  %s\n", (unsigned)nr,
                (g_syscalls[nr].name != NULL) ? g_syscalls[nr].name : "(unnamed)");
        n++;
    }

    kprintf("[syscall] total registered=%u abi=%u\n",
            (unsigned)n, (unsigned)BANIX_SYSCALL_ABI_VERSION);
}
