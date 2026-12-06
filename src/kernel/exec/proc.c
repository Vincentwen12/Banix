/*
 * Banix — SYS_exec / SYS_spawn / SYS_waitpid (阶段 6)
 *
 * 见 src/kernel/exec/proc.h 的文件头: 语义、argv 的范围、waitpid 的编码都在那里。
 *
 * 本文件只做三件事: 参数校验 (一律 copy_*_user)、调用 exec 内核核心装载镜像、
 * 以及把"进程"这一层的簿记 (vspace / fd 表 / cwd / brk / 已结束孩子) 串起来。
 * 它不知道 .bex 或 ELF 的任何字节布局 —— 那是 exec.c 的注册表决定的。
 */

#include "proc.h"

#include <kernel/exec.h>
#include <kernel/idt.h>          /* user_enter() */
#include <kernel/io.h>           /* wrmsr() —— 显式写 MSR_FS_BASE */
#include <kernel/pmm.h>          /* pmm_alloc_page() (保证清零) */
#include <kernel/vspace.h>       /* vspace_map / vspace_vma_add / VMA_ANON */

/*
 * ---- 初始 TCB 页 (动态链接必须的"第一次进用户态就有合法 TLS") ----
 *
 * 为什么需要: `linux_restore_fs_base()` 只在**系统调用返回**时写 MSR_FS_BASE, 而进程
 * **第一次**进用户态之前没有任何系统调用返回 ⇒ 若 ld.so 在这之前访问 `%fs:8`
 * (TLS/canary), FS base 还是 0 ⇒ 用户态读地址 0x8 ⇒ #PF cr2=0x8 ⇒ SIGSEGV(139)。
 * 所以 exec 必须自己给一个**合法的零页**当初始 TLS, 并显式写一次 MSR。
 *
 * **值用宏算, 不写字面量** (本阶段被"同一个数散落多处、改了一处"咬过多次):
 * 放在栈区下方一页。brk 的守卫是 `new_brk >= VSPACE_STACK_TOP - VSPACE_STACK_MAX`,
 * 所以 brk 永远长不到这里; 它也在栈 VMA 之外 (另见下面登记的 VMA_ANON)。
 */
#define TCB_INIT_PAGE_SIZE 4096ull
#define TCB_INIT_VA       (VSPACE_STACK_TOP - VSPACE_STACK_MAX - TCB_INIT_PAGE_SIZE)

_Static_assert((TCB_INIT_VA & (TCB_INIT_PAGE_SIZE - 1ull)) == 0ull,
               "TCB_INIT_VA 必须页对齐");
_Static_assert(TCB_INIT_VA < VSPACE_STACK_TOP - VSPACE_STACK_MAX,
               "TCB_INIT_VA 必须在栈区下方 (否则会与栈 VMA 重叠)");
_Static_assert(TCB_INIT_VA > VSPACE_MIN_ADDR,
               "TCB_INIT_VA 必须在用户可映射区内");
#include <kernel/kheap.h>        /* kmalloc / kfree (exec 的镜像缓冲 + argv 池) */
#include <kernel/kprintf.h>
#include <kernel/log.h>
#include <kernel/kstring.h>      /* strlen (argv 字符串长度) */
#include <kernel/paging.h>       /* PTE_USER/PTE_WRITE + paging_phys_to_virt (HHDM 写) */
#include <kernel/sched.h>
#include <kernel/syscall_k.h>
#include <kernel/vfs.h>
#include <kernel/vspace.h>
#include <kernel/waitqueue.h>    /* wait_event_timeout (SYS_wait 的阻塞等待) */

#include <banix/error.h>
#include <banix/syscall.h>

#include <stddef.h>
#include <stdint.h>

/*
 * 阶段 7 诊断: exec 阶段标记 (task-66)。
 *
 * **默认关闭**: 只有 -DBANIX_EXEC_TRACE 才编译进去 (Lead 会在 build.ps1 加这个开关)。
 * 为什么需要: 诊断里用户侧最后一条是 "SHC exec seg=0", 而两条 `sys_exec:` 行都出现过
 * —— "进 exec 之前"与"exec 内部"之间是当前**唯一没有仪器的黑盒**。这六条标记把它打开:
 *
 *   enter 有 / loaded 无   => 卡在 exec_load_path (VFS 读 / 加载器 / BEX 解析)
 *   loaded 有 / switching 无 => 卡在 argv/envp 摆栈或 fd(CLOEXEC) 处理
 *   switching 有 / destroying 无 => 卡在 vspace_switch
 *   六条全有             => exec 走完了, 故障在 arch 的 user_enter / iretq
 *
 * 【纪律】带 trace 的构建会改变串口输出, **其表不具验收含义**; 普通构建里
 * EXEC_TRACE() 展开为 ((void)0), 一个字节的输出都不会加 (已用 objdump 验证)。
 *
 * 位置说明: 第一条只能放在 read_user_path() 之后 —— 在那之前 path 还不是字符串,
 * 打印用户指针而不校验它正是本仓库一直拒绝的做法。read_user_path 失败/非用户线程
 * 这两条早退路径本来就没有 `sys_exec:` 行, 所以 trace 构建里给它们各补一条, 免得
 * "标记没出现" 被误读成 "没进 sys_exec"。
 */
#ifdef BANIX_EXEC_TRACE
#define EXEC_TRACE(...) kprintf(__VA_ARGS__)
#else
#define EXEC_TRACE(...) ((void)0)
#endif

/* vfs_open/vfs_read 的路径缓冲大小 = VFS_PATH_MAX (256) */
#define PROC_PATH_MAX VFS_PATH_MAX

/* 每个"已结束但还没被 waitpid 回收"的孩子占一条记录 */
#define PROC_MAX_CHILD_RECORDS 64

/* syscall.c 提供: 把某线程的 program break 起点登记进 syscall 层的 brk 簿记。
 * (没有放进 syscall_k.h, 沿用 init_proc.c 里 extern 声明的惯例。) */
extern void syscall_set_initial_brk(uint32_t tid, uint64_t brk);

/*
 * exec/fork.c 提供: SYS_fork 本体 (阶段 7)。
 * 签名是 syscall_k.h 的 syscall_regs_fn_t 形状 —— 它需要父进程的寄存器现场。
 * proc.h(阶段 6 的文件) 不在本次写盘范围内, 所以按同一个 extern 惯例在这里声明,
 * 而不是去改那个头文件。
 */
extern long sys_fork(struct regs *r, uint64_t a0, uint64_t a1, uint64_t a2,
                     uint64_t a3, uint64_t a4, uint64_t a5);

/*
 * 本文件实现的阶段 7 号位: wait(251) 与 getppid(29)。
 * proc.h 声明了 23/24/25 三个, 但它不在本次写盘范围 —— 所以自带原型
 * (同时也是 -Wmissing-prototypes 的要求)。
 */
long sys_wait(uint64_t status_uptr, uint64_t a1, uint64_t a2, uint64_t a3,
              uint64_t a4, uint64_t a5);
long sys_getppid(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                 uint64_t a4, uint64_t a5);

/* ===================================================================== */
/* 已结束孩子的记录 (waitpid 用)                                          */
/* ===================================================================== */

/*
 * 为什么需要这张表: spawn 是阻塞的, 孩子的退出码在 spawn 内部就拿到了, 但如果
 * 父亲之后调用 waitpid(child), 必须还能查到"这个孩子已经结束、退出码是多少"。
 * 阶段 6 不做真正的僵尸队列 (那需要把退出码挂在 TCB 上并与 reap 协调), 用一个
 * 小环形表就够了: 一条记录 = (父亲 tid, 孩子 tid, 退出码)。
 */
struct child_record {
    uint32_t parent;
    uint32_t child;
    int32_t  code;
    uint8_t  used;
};

static struct child_record g_children[PROC_MAX_CHILD_RECORDS];

static void child_record_add(uint32_t parent, uint32_t child, int code)
{
    for (uint32_t i = 0; i < PROC_MAX_CHILD_RECORDS; i++) {
        if (!g_children[i].used) {
            g_children[i] = (struct child_record){ parent, child, (int32_t)code, 1 };
            return;
        }
    }

    /* 表满: 顶掉同一个父亲最旧的一条 (而不是让新孩子查不到) */
    for (uint32_t i = 0; i < PROC_MAX_CHILD_RECORDS; i++) {
        if (g_children[i].parent == parent) {
            kprintf("proc: child table full, dropping the oldest record of tid %u\n",
                    (unsigned)parent);
            g_children[i] = (struct child_record){ parent, child, (int32_t)code, 1 };
            return;
        }
    }

    kprintf("proc: child table full; waitpid(%u) will report ECHILD\n", (unsigned)child);
}

/* 只查不删 (先查 -> 写回用户态 -> 成功后再删, 免得 EFAULT 时把状态弄丢) */
static struct child_record *child_record_find(uint32_t parent, int64_t pid)
{
    for (uint32_t i = 0; i < PROC_MAX_CHILD_RECORDS; i++) {
        struct child_record *r = &g_children[i];

        if (r->used && r->parent == parent && (pid == -1 || r->child == (uint32_t)pid))
            return r;
    }

    return NULL;
}

/* ===================================================================== */
/* proc_init                                                             */
/* ===================================================================== */

void proc_init(void)
{
    static int inited;

    if (inited)
        return;
    inited = 1;

    /* 可执行格式注册表: "bex" 优先, 然后 "elf" (幂等) */
    exec_init();

    int ok = 0;

    if (syscall_register(BANIX_SYS_exec,    sys_exec,    "exec")    == BANIX_OK) ok++;
    if (syscall_register(BANIX_SYS_spawn,   sys_spawn,   "spawn")   == BANIX_OK) ok++;
    if (syscall_register(BANIX_SYS_waitpid, sys_waitpid, "waitpid") == BANIX_OK) ok++;
    if (syscall_register(BANIX_SYS_wait,    sys_wait,    "wait")    == BANIX_OK) ok++;
    if (syscall_register(BANIX_SYS_getppid, sys_getppid, "getppid") == BANIX_OK) ok++;

    /*
     * fork(28) 走**带寄存器现场**的那张表 (syscall_regs_fn_t): 子进程要在父进程的
     * 同一调用点以 rax=0 返回, 所以内核必须拿到父进程的用户寄存器现场来构造 iretq 帧。
     * 一个号位只注册一次 —— 28 只在这里注册。
     */
    if (syscall_register_regs(BANIX_SYS_fork, sys_fork, "fork")     == BANIX_OK) ok++;

    kprintf("proc: exec formats=%u, registered %d/6 syscalls "
            "(%u/%u/%u/%u/%u/%u)\n",
            (unsigned)exec_format_count(), ok,
            (unsigned)BANIX_SYS_exec,   (unsigned)BANIX_SYS_spawn,
            (unsigned)BANIX_SYS_waitpid, (unsigned)BANIX_SYS_wait,
            (unsigned)BANIX_SYS_getppid, (unsigned)BANIX_SYS_fork);
}

/* ===================================================================== */
/* 公共小工具                                                            */
/* ===================================================================== */

/*
 * 用户态路径 -> 内核栈缓冲, 只用于**校验与日志** (返回 0 / -EFAULT / -EINVAL 空路径)。
 *
 * 注意: 装载时传给 exec_load_path 的仍然是**用户态指针** —— 这是 task-32 给
 * exec_source 定的契约: "路径经 copy_str_from_user 拷进内核栈缓冲" 是在 read_all
 * 内部做的 (exec_source_vfs.c)。也就是说 path 会被拷两次: 一次在这里 (为了在
 * 任何分配之前就把 EFAULT/EINVAL 判掉并留下可读的日志), 一次在来源内部 (真正生效
 * 的那一份)。两处都走 copy_str_from_user, 语义一致, 没有 TOCTOU 风险面 (就算用户
 * 在这两次之间改了字符串, 生效的也是来源那一次拷到的内容)。
 */
static int read_user_path(char *dst, uint64_t uptr, size_t max)
{
    if (uptr == 0)
        return BANIX_EINVAL;

    int rc = copy_str_from_user(dst, (const char *)(uintptr_t)uptr, max);

    if (rc != BANIX_OK)
        return rc;

    return (dst[0] == '\0') ? BANIX_EINVAL : BANIX_OK;
}

/* ===================================================================== */
/* argv + envp: 用户参数 -> 子进程用户栈                                  */
/* ===================================================================== */
/*
 * 布局契约 (authoritative: include/banix/bex.h 的栈契约 + user/lib/start.S:36-38):
 *
 *      user_sp + 0                        : argc
 *      user_sp + 8                        : argv[0]
 *      ...                                : argv[argc-1]
 *      user_sp + 8*(argc+1)               : NULL            (argv 终止符)
 *      user_sp + 8*(argc+2)               : envp[0]         <== **envp 本体从这里开始**
 *      ...                                : envp[envc-1]
 *      user_sp + 8*(argc+2+envc)          : NULL            (envp 终止符)
 *
 * 也就是 argv = user_sp+8, envp = argv + 8*(argc+1) —— 与 user/lib/start.S 的
 * `leaq 8(%rcx,%rax,8), %rdx` (rcx=argv, rax=argc) **逐字一致**。
 * 这是**两个文件之间的契约**: 改这里必须同时改 start.S, 反之亦然。
 * (阶段 6 的 argv_place 只把 user_sp+8*(argc+2) 写了一个 envp 终止 NULL, 没有环境
 *  变量本体 —— envp 支持补的就是这一段。)
 *
 * 字符串本体摆在**更高的地址**上 (从栈顶那一页的末尾往低处放)。
 *
 * 上限 (越界一律 -BANIX_EINVAL):
 *   ARG_MAX_ELEMS 32    —— 每个数组的元素个数 (argv / envp 各自算)
 *   ARG_STR_MAX   256   —— 单个字符串长度 (不含结尾 NUL)
 *   ARG_POOL_MAX  4096  —— argv+envp 所有字符串+NUL 的**总**字节
 * 池为什么是共享的: 数组与字符串都必须塞进**栈顶那一页** (user_sp..user_sp+4096),
 * 一页只有 4096 字节, 所以两个数组的字符串只能合起来算 —— 这是布局的直接后果。
 *
 * 【为什么一律 -EINVAL 而不是 EFAULT】元素过多 / 单串过长 / 总字节超限 / 数组里或
 * 字符串里指针不可读 —— 全部归一成 -BANIX_EINVAL, 与 argv 的做法一致。这与 path 的
 * "指针不可读 -> EFAULT" **不同, 是有意为之** (Lead 在 task-32 的补充要求里指定);
 * 后来人不要为了"统一"把它改成 EFAULT。
 * 绝不留下半个子进程: 调用它的地方都在建线程之前, 失败路径只销毁那个没人见过的 vspace。
 */
#define ARG_MAX_ELEMS 32u
#define ARG_STR_MAX   256u
#define ARG_POOL_MAX  4096u

/*
 * read_user_cstr() 的缓冲容量 = 内容上限 + 2。
 * 为什么是 +2 而不是 +1: 要能**区分**"刚好 256 字节"和"超过 256 字节", 就必须真的
 * 读到第 257 个字节去确认那里是 NUL。只给 +1 (257) 的话, 一个正好 256 字节的字符串
 * 会因为"在 256 字节内没看到 NUL"被判成超长 —— 上限就成了 255, 与文档不符。
 * (宿主测试 build/fork-it 专门钉了这条: 256 字节必须 OK, 257 必须 EINVAL。)
 */
#define ARG_CSTR_MAX (ARG_STR_MAX + 2u)

/* 一个字符串数组的规划 (argv 与 envp 各一份) */
struct strvec_plan {
    uint32_t count;
    uint64_t uptr[ARG_MAX_ELEMS];    /* 用户态字符串指针 (打印 argv_str= 用) */
    uint32_t off[ARG_MAX_ELEMS];     /* 字符串在共享池里的偏移 */
    uint32_t len[ARG_MAX_ELEMS];     /* 字符串长度 (不含 NUL) */
};

struct args_plan {
    struct strvec_plan argv;
    struct strvec_plan envp;
    uint32_t           pool_used;    /* 共享池已用字节 (含 NUL) */
};

/*
 * 读一个用户态 NUL 结尾字符串 (最多 max-1 字节 + NUL) 到内核缓冲。
 * 按**页内剩余**分块拷贝: 既不会跨过未映射的页乱读, 也不会因为"字符串正好落在页尾"
 * 而误报 (这是 copy_from_user 整段校验语义下的正确做法)。
 * 返回 0 / -BANIX_EFAULT (地址不可读) / -BANIX_EINVAL (超过 max 还没有 NUL)。
 */
static int read_user_cstr(char *dst, uint64_t uva, size_t max)
{
    size_t i = 0;

    while (i + 1 < max) {
        size_t page_off = (size_t)((uva + i) & 0xFFFull);
        size_t n        = 4096u - page_off;
        int    rc;

        if (n > max - 1u - i)
            n = max - 1u - i;

        rc = copy_from_user(dst + i, (const void *)(uintptr_t)(uva + i), n);
        if (rc != BANIX_OK)
            return rc;                   /* EFAULT */

        for (size_t k = 0; k < n; k++) {
            if (dst[i + k] == '\0') {
                dst[i + k] = '\0';
                return BANIX_OK;
            }
        }

        i += n;
    }

    dst[max - 1u] = '\0';
    return BANIX_EINVAL;                 /* 超长 (没有 NUL) */
}

/*
 * 解析一个用户态字符串数组 (argv 或 envp) 到共享池里。
 * **任何问题都返回 -BANIX_EINVAL** (元素数超限、单串超长、总字节超限、数组或字符串
 * 里的地址不可读) —— 见上面那段说明。uvec == 0 是合法的"空数组"。
 */
static int strvec_parse(uint64_t uvec, char *pool, struct args_plan *p,
                        struct strvec_plan *v)
{
    v->count = 0;

    if (uvec == 0)
        return BANIX_OK;

    for (uint32_t i = 0; i <= ARG_MAX_ELEMS; i++) {
        uint64_t elem = 0;

        /* 逐个元素读: 不要求整个数组连续可用, 也不会一次跨越未映射页 */
        if (copy_from_user(&elem, (const void *)(uintptr_t)(uvec + 8ull * i), 8u)
                != BANIX_OK)
            return BANIX_EINVAL;         /* 数组里含非法指针 */

        if (elem == 0)
            return BANIX_OK;             /* 正常终止 */

        if (i == ARG_MAX_ELEMS)
            return BANIX_EINVAL;         /* 元素数超限 */

        /*
         * 预留**最坏情况**的写入空间: read_user_cstr 在读不到 NUL 时会写
         * dst[max-1] = '\0' (max = ARG_CSTR_MAX), 所以池里必须真的有这么多位置,
         * 否则最后一个字符串会把池撑爆 (这是宿主测试 [D] 抓出来的真问题)。
         */
        if (p->pool_used + ARG_CSTR_MAX > ARG_POOL_MAX)
            return BANIX_EINVAL;         /* 总字节超限 */

        int rc = read_user_cstr(pool + p->pool_used, elem, (size_t)ARG_CSTR_MAX);

        if (rc != BANIX_OK)              /* EFAULT(不可读) / EINVAL(超长) */
            return BANIX_EINVAL;         /* 任何问题统一 -EINVAL, 见上面说明 */

        size_t len = strlen(pool + p->pool_used);

        if (p->pool_used + len + 1u > (size_t)ARG_POOL_MAX)
            return BANIX_EINVAL;         /* 总字节超限 */

        v->uptr[i] = elem;               /* 原样的用户态指针: 打印 argv_str= 用 */
        v->off[i]  = p->pool_used;
        v->len[i]  = (uint32_t)len;
        p->pool_used += (uint32_t)(len + 1u);
        v->count   = i + 1u;
    }

    return BANIX_EINVAL;                 /* 不可达: 循环里 i == ARG_MAX_ELEMS 已返回 */
}

/*
 * argv + envp 一起解析 (spawn / exec / fork+exec 三条路径共用这一份)。
 * 两个都为空时不需要池 (pool 可为 NULL)。
 */
static int args_parse(uint64_t uargv, uint64_t uenvp, char *pool,
                      struct args_plan *p)
{
    p->pool_used  = 0;
    p->argv.count = 0;
    p->envp.count = 0;

    if (uargv == 0 && uenvp == 0)
        return BANIX_OK;                 /* argc = 0, envc = 0 */

    if (pool == NULL)
        return BANIX_ENOMEM;             /* 调用方应当已经分配 (防御) */

    int rc = strvec_parse(uargv, pool, p, &p->argv);

    if (rc != BANIX_OK)
        return rc;

    return strvec_parse(uenvp, pool, p, &p->envp);
}

/*
 * 把 [src, src+len) 写进 vs 的用户地址 va —— 经 HHDM, 逐页确认映射与权限。
 * (不能用 copy_to_user: 那是"当前"地址空间。)
 */
static int write_user_bytes(struct vspace *vs, uint64_t va, const void *src, size_t len)
{
    const uint8_t *s = (const uint8_t *)src;

    while (len > 0) {
        uint64_t pa     = 0;
        uint64_t flags  = 0;
        size_t   page_off = (size_t)(va & 0xFFFull);
        size_t   n        = 4096u - page_off;

        if (n > len)
            n = len;

        /* 页对齐后查: 页没映射 / 不可写 -> 这个子进程的栈放不下参数 */
        if (vspace_query(vs, va & ~0xFFFull, &pa, &flags) != BANIX_OK || pa == 0)
            return BANIX_EINVAL;

        if ((flags & (PTE_USER | PTE_WRITE)) != (PTE_USER | PTE_WRITE))
            return BANIX_EINVAL;

        uint8_t *dst = (uint8_t *)(uintptr_t)paging_phys_to_virt(pa) + page_off;

        for (size_t i = 0; i < n; i++)
            dst[i] = s[i];

        va  += n;
        s   += n;
        len -= n;
    }

    return BANIX_OK;
}

/*
 * ---- L1b: PT_INTERP 的 auxv (只在 has_interp 时调用; 静态路径不经过这里) ----
 *
 * 位置: envp 终止 NULL **之后**紧接 auxv 数组 —— rtld 就是从 envp+envc+1 开始扫的,
 * 中间不能插填充。8 项必需条目 + AT_NULL 终结项 (ABI 要求, rtld 靠它停下)。
 *
 * AT_RANDOM 的 16 字节由 `rdtsc` + xorshift 生成。**非密码学安全**: 它只当栈保护/
 * 指针混淆的种子, 不是密钥, 也不该被当成不可预测的随机源。
 *
 * 全部写入仍落在 [user_sp, user_sp+4096) 内 (越界返回 -EINVAL, 调用方 vspace_destroy)。
 */
static int auxv_place(struct vspace *vs, uint64_t user_sp, const struct args_plan *p,
                      uint64_t main_entry, const struct exec_image_info *info,
                      const char *exec_path)
{
    const uint64_t argc = p->argv.count;
    const uint64_t envc = p->envp.count;
    const uint64_t pos  = user_sp + 8ull * (argc + envc + 3ull);

    const size_t path_len = strlen(exec_path) + 1u;

    /* 预算: auxv(9*16) + AT_RANDOM(16) + 路径串 */
    if (pos + 16ull * 9ull + 16ull + (uint64_t)path_len > user_sp + 4096ull)
        return BANIX_EINVAL;

    /* 16 字节 AT_RANDOM 数据 (两个 u64), 非密码学安全 (见函数头) */
    uint32_t lo = 0, hi = 0;

    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));

    uint64_t s = ((uint64_t)hi << 32) | (uint64_t)lo;
    uint64_t rnd[2];

    s ^= 0x9E3779B97F4A7C15ull;

    for (int i = 0; i < 2; i++) {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        rnd[i] = s;
    }

    const uint64_t rand_va = pos + 16ull * 9ull;
    int rc = write_user_bytes(vs, rand_va, rnd, sizeof rnd);

    if (rc != BANIX_OK)
        return rc;

    const uint64_t path_va = rand_va + 16ull;
    rc = write_user_bytes(vs, path_va, exec_path, path_len);

    if (rc != BANIX_OK)
        return rc;

    struct { uint64_t tag; uint64_t val; } e[9];
    int n = 0;

    e[n].tag = 6u;  e[n].val = 4096ull;                        n++;  /* AT_PAGESZ */
    e[n].tag = 3u;  e[n].val = info->elf.main_phdr;            n++;  /* AT_PHDR (主程序) */
    e[n].tag = 4u;  e[n].val = (uint64_t)info->main_phentsize; n++;  /* AT_PHENT */
    e[n].tag = 5u;  e[n].val = (uint64_t)info->main_phnum;     n++;  /* AT_PHNUM */
    e[n].tag = 7u;  e[n].val = info->elf.interp_base;          n++;  /* AT_BASE (ld.so) */
    e[n].tag = 9u;  e[n].val = main_entry;                     n++;  /* AT_ENTRY (主程序!) */
    e[n].tag = 25u; e[n].val = rand_va;                        n++;  /* AT_RANDOM */
    e[n].tag = 31u; e[n].val = path_va;                        n++;  /* AT_EXECFN */
    e[n].tag = 0u;  e[n].val = 0ull;                           n++;  /* AT_NULL */

    /*
     * 诊断 (常开, 一行): ld.so 现在会退 127, 却**一个文件号位都不发** (真机实测
     * openat/stat/newfstatat 全零命中, 而 trace 已确认编进内核) ⇒ 故障在它自己的启动
     * 代码里、在"找/开共享库"**之前** ⇒ 必须看见**实际摆上栈的这 8 项**。
     * AT_PHNUM 尤其可疑: 它来自 exec.c 解析 e_phnum 之后的透传, 若为 0 或不对,
     * ld.so 遍历 program header 时会直接判废并以 127 退出。
     */
    KTRACE("[auxv] PHDR=0x%lx PHENT=%lu PHNUM=%lu BASE=0x%lx ENTRY=0x%lx "
            "PAGESZ=%lu RAND=0x%lx EXECFN=0x%lx\n",
            (unsigned long)info->elf.main_phdr,
            (unsigned long)info->main_phentsize,
            (unsigned long)info->main_phnum,
            (unsigned long)info->elf.interp_base,
            (unsigned long)main_entry,
            (unsigned long)4096u,
            (unsigned long)rand_va,
            (unsigned long)path_va);

    return write_user_bytes(vs, pos, e, (size_t)16u * (size_t)n);
}

/*
 * 把规划好的 argv + envp 摆到子进程栈顶 (user_sp 是 exec_load_image 给的初始 RSP)。
 * 全部写入都落在 [user_sp, user_sp+4096) 之内 —— 见上面的布局契约说明。
 */
static int args_place(struct vspace *vs, uint64_t user_sp, const struct args_plan *p,
                      const char *pool)
{
    const uint64_t argc = p->argv.count;
    const uint64_t envc = p->envp.count;

    /* 数组区: argc + argv(argc) + argv 终止 NULL + envp(envc) + envp 终止 NULL */
    const uint64_t array_bytes = 8ull * (argc + envc + 3ull);

    uint64_t argv_ptrs[ARG_MAX_ELEMS];
    uint64_t envp_ptrs[ARG_MAX_ELEMS];

    if (array_bytes > 4096ull)
        return BANIX_EINVAL;

    if ((uint64_t)p->pool_used > 4096ull - array_bytes)
        return BANIX_EINVAL;             /* 字符串 + 数组放不进栈顶那一页 */

    /* 字符串: 从页末尾往低地址摆; 指针值就是各自的起始地址 */
    uint64_t cursor = user_sp + 4096ull;
    int rc;

    for (uint32_t i = 0; i < p->argv.count; i++) {
        size_t n = (size_t)p->argv.len[i] + 1u;

        cursor -= n;

        rc = write_user_bytes(vs, cursor, pool + p->argv.off[i], n);
        if (rc != BANIX_OK)
            return rc;

        argv_ptrs[i] = cursor;
    }

    for (uint32_t i = 0; i < p->envp.count; i++) {
        size_t n = (size_t)p->envp.len[i] + 1u;

        cursor -= n;

        rc = write_user_bytes(vs, cursor, pool + p->envp.off[i], n);
        if (rc != BANIX_OK)
            return rc;

        envp_ptrs[i] = cursor;
    }

    /* 指针数组与两个终止 NULL: 从 user_sp (RSP) 往上按布局契约写 */
    uint64_t zero = 0;

    rc = write_user_bytes(vs, user_sp, &argc, sizeof argc);
    if (rc != BANIX_OK)
        return rc;

    if (argc > 0) {
        rc = write_user_bytes(vs, user_sp + 8ull, argv_ptrs, 8ull * argc);
        if (rc != BANIX_OK)
            return rc;
    }

    rc = write_user_bytes(vs, user_sp + 8ull * (argc + 1ull), &zero, sizeof zero);
    if (rc != BANIX_OK)
        return rc;                       /* argv 终止 NULL */

    if (envc > 0) {
        /* envp 本体: 紧跟 argv 的终止 NULL 之后 (== argv + 8*(argc+1), 见布局契约) */
        rc = write_user_bytes(vs, user_sp + 8ull * (argc + 2ull), envp_ptrs,
                              8ull * envc);
        if (rc != BANIX_OK)
            return rc;
    }

    /* envp 终止 NULL */
    return write_user_bytes(vs, user_sp + 8ull * (argc + envc + 2ull), &zero,
                            sizeof zero);
}

/* ===================================================================== */
/* SYS_spawn: 阻塞式, 返回子进程退出码                                    */
/* ===================================================================== */

long sys_spawn(uint64_t path_uptr, uint64_t argv_uptr, uint64_t envp_uptr,
               uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a3; (void)a4; (void)a5;

    char path[PROC_PATH_MAX];
    int  rc;

    rc = read_user_path(path, path_uptr, sizeof path);
    if (rc != BANIX_OK)
        return rc;

    /*
     * 只在系统调用里可达 => 一定来自用户线程。仍然判 NULL: 万一将来有人从内核线程
     * 调进来, 我们要的是 -EINVAL, 而不是在 sched_current() 的空指针上崩掉。
     */
    struct kthread *parent = sched_current();

    if (parent == NULL)
        return BANIX_EINVAL;

    /* ---- 1) 先建地址空间并装载镜像: 失败时"还没有子进程", 状态零变化 ---- */
    struct vspace *vs = vspace_create_user();

    if (vs == NULL)
        return BANIX_ENOMEM;

    struct exec_source src;
    exec_source_vfs(&src);

    uint64_t    entry = 0, user_sp = 0, brk = 0;
    const char *fmt = NULL;
    struct exec_image_info info;        /* L1b: has_interp / interp_entry / e_phnum */

    rc = exec_load_path(&src, (const char *)(uintptr_t)path_uptr, vs,
                        &entry, &user_sp, &brk, &fmt, &info);
    if (rc != BANIX_OK) {
#ifdef BANIX_QUIET_TRACE
/* 安静模式(交互会话): 静默 sys_spawn/sys_exec 的过程日志(每次外部命令都打)。
 * 默认不变 ⇒ 阶段 7 的 [shell]/[exec] 取证行照旧存在。代价: 本文件错误诊断也静默。 */
#define kprintf(...) ((void)0)
#endif
        kprintf("sys_spawn: cannot load \"%s\" (%d)\n", path, rc);
        vspace_destroy(vs);                  /* vs 还没交给任何线程, 由这里回收 */
        return rc;
    }

    if (entry == 0 || user_sp == 0) {         /* 装载器契约不该违反, 但绝不带着 0 入口进 Ring 3 */
        kprintf("sys_spawn: loader returned entry=0x%lx user_sp=0x%lx\n",
                (unsigned long)entry, (unsigned long)user_sp);
        vspace_destroy(vs);
        return BANIX_ENOEXEC;
    }

    /*
     * ---- 2) argv + envp: 解析到内核缓冲 -> 经 HHDM 摆到子进程栈顶 ----
     *
     * 刻意放在**建线程之前**: 参数有任何问题 (元素过多/串太长/总字节超限/非法指针/
     * 栈页没映射) 时, 这个"进程"还只是一个谁都还没见过的 vspace, 直接销毁就干净了,
     * 不存在任何一个"半个子进程"的中间态。envp 与 argv 走**同一份**实现, 上限与
     * 错误码也相同 (任何问题一律 -EINVAL, 见 args_parse 上方的说明)。
     */
    char *pool = NULL;

    if (argv_uptr != 0 || envp_uptr != 0) {
        pool = (char *)kmalloc((size_t)ARG_POOL_MAX);
        if (pool == NULL) {
            kprintf("sys_spawn: cannot allocate the argv/envp pool\n");
            vspace_destroy(vs);
            return BANIX_ENOMEM;
        }
    }

    struct args_plan plan;

    rc = args_parse(argv_uptr, envp_uptr, pool, &plan);
    if (rc != BANIX_OK) {
        kprintf("sys_spawn: bad argv/envp (%d)\n", rc);
        if (pool != NULL)
            kfree(pool);
        vspace_destroy(vs);
        return rc;
    }

    /*
     * ---- L1b: PT_INTERP: 入口改成 ld.so, AT_ENTRY 仍是主程序 ----
     *
     * 对齐: ABI 要求进程入口的 RSP 16B 对齐; 只在解释器分支里调整 (静态路径一个字节
     * 不动)。下面这行打印证明的是**到达跳转点**; "真的跳进 ld.so 并跑完重定位"只能
     * 由 ld.so 自身输出/子进程退出码证明, 两者不许混为一谈。
     */
    const uint64_t main_entry = entry;

    if (info.elf.has_interp) {
        KTRACE("[interp] entering ld.so (main_entry=0x%lx)\n",
                (unsigned long)main_entry);

        entry = info.elf.interp_entry;

        if ((user_sp & 0xFULL) != 0ull)
            user_sp -= 8ull;
    }

    rc = args_place(vs, user_sp, &plan, pool);

    if (pool != NULL)
        kfree(pool);                     /* 已经拷进子进程地址空间, 池可以放掉了 */

    if (rc != BANIX_OK) {
        kprintf("sys_spawn: cannot lay out argc=%u envc=%u on the child stack (%d)\n",
                (unsigned)plan.argv.count, (unsigned)plan.envp.count, rc);
        vspace_destroy(vs);
        return rc;
    }

    if (info.elf.has_interp) {
        rc = auxv_place(vs, user_sp, &plan, main_entry, &info, path);

        if (rc != BANIX_OK) {
            kprintf("sys_spawn: cannot lay out auxv (%d)\n", rc);
            vspace_destroy(vs);
            return rc;
        }
    }

    /* ---- 2) 子进程的 fd 表: **只继承 0/1/2** (见 vfs.h 的 dup_stdio 契约) ---- */
    struct fdtable *fds = NULL;

    rc = vfs_fdtable_create(&fds);
    if (rc != BANIX_OK) {
        kprintf("sys_spawn: vfs_fdtable_create() failed (%d)\n", rc);
        vspace_destroy(vs);
        return rc;
    }

    rc = vfs_fdtable_dup_stdio(parent->fds, fds);
    if (rc != BANIX_OK) {
        kprintf("sys_spawn: vfs_fdtable_dup_stdio() failed (%d)\n", rc);
        vfs_fdtable_destroy(fds);
        vspace_destroy(vs);
        return rc;
    }

    /*
     * ---- 3) 建线程 + 挂 fds/cwd: **必须关抢占** ----
     *
     * 照抄 init_proc.c 里修好的那段: sched.c 给新线程把 fds/cwd 置 NULL, 而新线程
     * 一旦被调度就会立刻跑起来 —— 不关抢占就可能出现"新线程已经在用户态跑、fd 表
     * 还没挂上"的竞态, 表现为它的 write 全部 EBADF 却照样 exit(0) (最难查的一类错)。
     * 关抢占期间我们**不阻塞**, 所以新线程不可能抢先跑; 赋值完再开抢占。
     */
    struct dentry *cwd = parent->cwd;

    sched_set_preemption(0);

    uint32_t tid = kthread_create_user("user", entry, user_sp, vs);

    if (tid == KTHREAD_ID_INVALID) {
        sched_set_preemption(1);
        kprintf("sys_spawn: kthread_create_user() failed\n");
        vfs_fdtable_destroy(fds);
        vspace_destroy(vs);
        return BANIX_ENOMEM;
    }

    struct kthread *child = sched_find_by_id(tid);

    if (child == NULL) {
        sched_set_preemption(1);
        kprintf("sys_spawn: cannot find the new thread %u\n", (unsigned)tid);
        vfs_fdtable_destroy(fds);
        vspace_destroy(vs);
        return BANIX_ENOENT;
    }

    child->fds = fds;
    child->cwd = cwd;
    if (cwd != NULL)
        vfs_dentry_get(cwd);             /* 两个线程各持一份引用 */

    sched_set_preemption(1);             /* 新线程从这一刻起才有机会跑 */

    /* 子进程的 program break 起点: exec 装载器算出来的 */
    syscall_set_initial_brk(tid, brk);

    /*
     * 诊断行 —— 字段名是**冻结契约** (qemu-harness 的覆盖审计按名字计数, 见 task-32):
     *   argc=       参数个数
     *   argv=       argv **数组**的用户态指针; argv == NULL 时打字面量 NULL
     *   argv_str=   argv[0] **字符串**的用户态指针
     *   off=        **argv_str 的页内偏移** (紧跟在 argv_str= 之后; 偏移不是地址, 审计里刻意不计入)
     *               取 argv_str 而非 argv 的偏移: argv_str 才是 copy_str_from_user 直接消费的
     *               指针, 而 argv 数组指针通常恰是页对齐的, 看它没有信息量。
     * argv == NULL 时只打 `argc=0 argv=NULL` —— 不打 `argv=0x0`, 也不打 `off=0x000`
     * (0x0 会被审计当成一个"对齐样本"污染统计)。
     */
    if (argv_uptr == 0) {
        KTRACE("sys_spawn: \"%s\" (%s) argc=0 argv=NULL -> tid=%u entry=0x%lx "
                "user_sp=0x%lx brk=0x%lx\n",
                path, (fmt != NULL) ? fmt : "?", (unsigned)tid,
                (unsigned long)entry, (unsigned long)user_sp, (unsigned long)brk);
    } else if (plan.argv.count > 0) {
        KTRACE("sys_spawn: \"%s\" (%s) argc=%u argv=0x%lx argv_str=0x%lx off=0x%03lx -> "
                "tid=%u entry=0x%lx user_sp=0x%lx brk=0x%lx\n",
                path, (fmt != NULL) ? fmt : "?", (unsigned)plan.argv.count,
                (unsigned long)argv_uptr, (unsigned long)plan.argv.uptr[0],
                (unsigned long)(plan.argv.uptr[0] & 0xFFFull),
                (unsigned)tid, (unsigned long)entry, (unsigned long)user_sp,
                (unsigned long)brk);
    } else {
        /* argv 非 NULL 但是空数组: 没有 argv[0] -> 没有字符串偏移可看 -> 不打 off= */
        KTRACE("sys_spawn: \"%s\" (%s) argc=0 argv=0x%lx argv_str=NULL -> "
                "tid=%u entry=0x%lx user_sp=0x%lx brk=0x%lx\n",
                path, (fmt != NULL) ? fmt : "?", (unsigned long)argv_uptr,
                (unsigned)tid, (unsigned long)entry, (unsigned long)user_sp,
                (unsigned long)brk);
    }

    /* ---- 4) 阻塞等子进程结束, 把退出码带回去 ---- */
    int code = 0;

    rc = kthread_join(tid, &code);
    if (rc != BANIX_OK) {
        /*
         * join 失败 (例如 tid 非法): 子进程的资源归它自己/reap 通道, 我们**不碰**,
         * 更不能销毁它的 vspace/fd 表 —— 它可能还在跑。
         */
        kprintf("sys_spawn: kthread_join(%u) failed (%d)\n", (unsigned)tid, rc);
        return rc;
    }

    child_record_add(parent->id, tid, code);   /* 供 waitpid 查询 (每个孩子只回收一次) */

    KTRACE("sys_spawn: tid=%u exited with %d\n", (unsigned)tid, code);

    return (long)code;
}

/* ===================================================================== */
/* SYS_exec: 用新映像替换当前进程 (成功不返回)                            */
/* ===================================================================== */

long sys_exec(uint64_t path_uptr, uint64_t argv_uptr, uint64_t envp_uptr,
              uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a3; (void)a4; (void)a5;

    char path[PROC_PATH_MAX];
    int  rc;

    rc = read_user_path(path, path_uptr, sizeof path);
    if (rc != BANIX_OK) {
        /* trace 构建下把这两条早退也点出来, 免得"没有 enter"被读成"没进 sys_exec" */
        EXEC_TRACE("[exec] bad path rc=%d (before enter)\n", rc);
        return rc;
    }

    struct kthread *me = sched_current();

    if (me == NULL || me->vspace == NULL) {
        EXEC_TRACE("[exec] enter rejected: no vspace (kernel thread)\n");
        return BANIX_EINVAL;             /* 纯内核线程没有"当前映像"可替换 */
    }

    /* 阶段标记 1/6: 已进入 exec 且 path 可读 (详见文件上方 EXEC_TRACE 的判别式) */
    EXEC_TRACE("[exec] enter tid=%u path=%s\n", (unsigned)me->id, path);

    /*
     * ---- 第一步 (可能失败的都在这一半): 把新映像装进**新的** vspace ----
     *
     * 这就是"先装好再切"的全部意义: 只要这一步失败, 当前进程的地址空间、fd 表、
     * brk 一个字节都没动过, 用户可以照常继续跑 (拿到 -ENOEXEC 后重试别的路径)。
     */
    struct vspace *vs = vspace_create_user();

    if (vs == NULL)
        return BANIX_ENOMEM;

    struct exec_source src;
    exec_source_vfs(&src);

    uint64_t    entry = 0, user_sp = 0, brk = 0;
    const char *fmt = NULL;
    struct exec_image_info info;        /* L1b: has_interp / interp_entry / e_phnum */

    rc = exec_load_path(&src, (const char *)(uintptr_t)path_uptr, vs,
                        &entry, &user_sp, &brk, &fmt, &info);
    if (rc != BANIX_OK) {
        kprintf("sys_exec: cannot load \"%s\" (%d) - current image untouched\n", path, rc);
        vspace_destroy(vs);
        return rc;
    }

    if (entry == 0 || user_sp == 0) {
        kprintf("sys_exec: loader returned entry=0x%lx user_sp=0x%lx\n",
                (unsigned long)entry, (unsigned long)user_sp);
        vspace_destroy(vs);
        return BANIX_ENOEXEC;
    }

    /* 阶段标记 2/6: 映像已装进新 vspace 且入口/栈有效 */
    EXEC_TRACE("[exec] loaded tid=%u fmt=%s\n", (unsigned)me->id,
               (fmt != NULL) ? fmt : "?");

    /*
     * argv/envp: 与 spawn 同一套 (解析到内核缓冲 -> 经 HHDM 摆进**新** vspace 的栈顶)。
     *
     * 顺序关键: argv/envp 的**读**发生在当前 (旧) 地址空间里 —— 用户的指针指向的是
     * 当前进程的内存, 所以必须在 vspace_switch() 之前读完; 而**写**是写进新 vspace
     * (经 HHDM), 不需要也不应该切 CR3。失败时只销毁新 vspace, 当前进程毫发无损。
     */
    char *pool = NULL;

    if (argv_uptr != 0 || envp_uptr != 0) {
        pool = (char *)kmalloc((size_t)ARG_POOL_MAX);
        if (pool == NULL) {
            kprintf("sys_exec: cannot allocate the argv/envp pool\n");
            vspace_destroy(vs);
            return BANIX_ENOMEM;
        }
    }

    struct args_plan plan;

    rc = args_parse(argv_uptr, envp_uptr, pool, &plan);
    if (rc != BANIX_OK) {
        kprintf("sys_exec: bad argv/envp (%d) - current image untouched\n", rc);
        if (pool != NULL)
            kfree(pool);
        vspace_destroy(vs);
        return rc;
    }

    /*
     * ---- L1b: PT_INTERP (exec 路径) ----
     * 同 spawn: 入口改 ld.so, AT_ENTRY 仍是主程序; 跳转前的那行打印只证明"到达跳转点"。
     */
    const uint64_t main_entry = entry;

    if (info.elf.has_interp) {
        KTRACE("[interp] entering ld.so (main_entry=0x%lx)\n",
                (unsigned long)main_entry);

        entry = info.elf.interp_entry;

        if ((user_sp & 0xFULL) != 0ull)
            user_sp -= 8ull;
    }

    rc = args_place(vs, user_sp, &plan, pool);

    if (pool != NULL)
        kfree(pool);

    if (rc != BANIX_OK) {
        kprintf("sys_exec: cannot lay out argc=%u envc=%u on the new stack (%d)\n",
                (unsigned)plan.argv.count, (unsigned)plan.envp.count, rc);
        vspace_destroy(vs);
        return rc;
    }

    if (info.elf.has_interp) {
        rc = auxv_place(vs, user_sp, &plan, main_entry, &info, path);

        if (rc != BANIX_OK) {
            kprintf("sys_exec: cannot lay out auxv (%d)\n", rc);
            vspace_destroy(vs);
            return rc;
        }
    }

    /* 阶段标记 3/6: argv/envp 已摆进新地址空间 */
    EXEC_TRACE("[exec] argv ok tid=%u\n", (unsigned)me->id);

    /*
     * ---- 第二步: 切换 (下面不再有任何可能失败的操作) ----
     *
     * 顺序是刻意的:
     *   1. 先更新 TCB (vspace/entry/stack) —— 万一下面被抢占, 调度器切回来时
     *      用的是新地址空间, 状态也已经是自洽的;
     *   2. exec **保留** fd 表, 只关掉带 FD_CLOEXEC 的那些 (POSIX 语义);
     *   3. vspace_switch(vs) 之后 CR3 指向新表。内核**高半区**是所有用户地址空间
     *      共享的 (vspace_create_user 会复制它), 而我们的内核栈与 TCB 都在那里,
     *      所以这条指令之后我们照常在这个栈上跑;
     *   4. 旧 vspace 此刻已不被任何 CR3 引用, 可以立刻销毁 —— 留着它反而要另找一个
     *      回收通道 (reap 只在"不是该线程自己的上下文"里调用, 见 reap.h), 而这里
     *      恰好是安全的那个时刻;
     *   5. user_enter() 不返回: 直接 iretq 进新映像的入口。
     */
    if (me->fds != NULL) {
        int crc = vfs_fdtable_close_cloexec(me->fds);

        if (crc != BANIX_OK)
            kprintf("sys_exec: close_cloexec failed (%d), continuing\n", crc);
    }

    /* 阶段标记 4/6: fd 表 (CLOEXEC) 处理完毕, 下面不再有可失败的操作 */
    EXEC_TRACE("[exec] cloexec done tid=%u\n", (unsigned)me->id);

    syscall_set_initial_brk(me->id, brk);

    struct vspace *old = me->vspace;

    me->vspace         = vs;
    me->user_entry     = entry;
    me->user_stack_top = user_sp;

    /* 阶段标记 5/6: 即将切 CR3 (若这条之后没有 6/6, 就是卡在 vspace_switch) */
    EXEC_TRACE("[exec] switching tid=%u\n", (unsigned)me->id);

    vspace_switch(vs);

    /* 阶段标记 6/6: 已在新地址空间里, 即将销毁旧 vspace */
    EXEC_TRACE("[exec] destroying old vs tid=%u\n", (unsigned)me->id);

    vspace_destroy(old);

    /*
     * 阶段标记 7/8: 旧地址空间**已回收完毕**。
     *
     * 为什么必须补这一条: 6/8 打在 vspace_destroy() **之前**, 而它之后原本没有任何标记,
     * 于是冻结点只能二选一地猜 (destroy 内部 / 之后的 user_enter)。补上 7/8 之后:
     *   最后停在 6/8 => 冻在 vspace_destroy(old) 内部;
     *   最后停在 7/8 => 冻在它之后到 user_enter 之间 (这段只有诊断 kprintf, 无实质步骤);
     *   最后停在 8/8 => 冻在 arch 的 user_enter_frame / iretq (转 arch-cpu)。
     */
    EXEC_TRACE("[exec] old vs destroyed tid=%u\n", (unsigned)me->id);

    /* 诊断行: 字段名与 spawn 完全一致 (argv= / argv_str= / off=), 见那里的注释 */
    if (argv_uptr == 0) {
        KTRACE("sys_exec: \"%s\" (%s) argc=0 argv=NULL -> tid=%u entry=0x%lx "
                "user_sp=0x%lx brk=0x%lx\n",
                path, (fmt != NULL) ? fmt : "?", (unsigned)me->id,
                (unsigned long)entry, (unsigned long)user_sp, (unsigned long)brk);
    } else if (plan.argv.count > 0) {
        KTRACE("sys_exec: \"%s\" (%s) argc=%u argv=0x%lx argv_str=0x%lx off=0x%03lx -> "
                "tid=%u entry=0x%lx user_sp=0x%lx brk=0x%lx\n",
                path, (fmt != NULL) ? fmt : "?", (unsigned)plan.argv.count,
                (unsigned long)argv_uptr, (unsigned long)plan.argv.uptr[0],
                (unsigned long)(plan.argv.uptr[0] & 0xFFFull),
                (unsigned)me->id, (unsigned long)entry, (unsigned long)user_sp,
                (unsigned long)brk);
    } else {
        KTRACE("sys_exec: \"%s\" (%s) argc=0 argv=0x%lx argv_str=NULL -> "
                "tid=%u entry=0x%lx user_sp=0x%lx brk=0x%lx\n",
                path, (fmt != NULL) ? fmt : "?", (unsigned long)argv_uptr,
                (unsigned)me->id, (unsigned long)entry, (unsigned long)user_sp,
                (unsigned long)brk);
    }

    /*
     * 阶段标记 8/8: 紧邻 user_enter —— 让"最后一条标记"能**唯一地**指向一个调用。
     * (entry / user_sp 上面那条 `sys_exec:` 诊断行已经打过, 这里不重复。)
     */
    /*
     * ---- 初始 TCB: 让**第一次**进用户态就有一个合法的 %fs 基址 ----
     *
     * 为什么必须在这里做: `linux_restore_fs_base()` 只在系统调用**返回**时写
     * MSR_FS_BASE, 而进入用户态之前的这段路上没有任何系统调用返回 ⇒ 若 ld.so 在这
     * 之前访问 `%fs:8` (TLS/canary), FS base = 0 ⇒ 用户态读 0x8 ⇒ #PF ⇒ SIGSEGV(139)。
     * 这里给一个合法的零页当初始 TLS 并显式写一次 MSR; glibc 之后自己发
     * ARCH_SET_FS 会覆盖它 —— **不改变任何 Linux 语义**, 只是把"必然致死的 0"
     * 换成"合法的零页"。
     *
     * 失败 (pmm 拿不到页 / vspace_map 失败) ⇒ **不设 fs_base、不写 MSR**, 保持 0,
     * 与改前行为一致, 且**绝不 panic**: 拿不到 TLS 顶多让 ld.so 走不通, 不该打死内核。
     */
    if (me->vspace != NULL) {
        const uint64_t tcb_pa = pmm_alloc_page();       /* PMM 保证清零 */

        if (tcb_pa != 0ull) {
            /* vspace_prot_to_pte 吃 Linux 的 prot 数值: 1 = R, 2 = W */
            const uint64_t tcb_flags = vspace_prot_to_pte(1ull | 2ull);

            if (vspace_map(me->vspace, TCB_INIT_VA, tcb_pa, tcb_flags) == BANIX_OK) {
                /*
                 * 再登记一个 VMA_ANON: 否则理论上极大规模的匿名增长可能撞上这一页。
                 * 登记失败只是少一道保护 —— 那页映射已经建立, TLS 仍然可用, 所以
                 * 不回滚、不报错 (它不该成为进用户态的拦路石)。
                 */
                (void)vspace_vma_add(me->vspace, TCB_INIT_VA,
                                     TCB_INIT_VA + TCB_INIT_PAGE_SIZE,
                                     tcb_flags, VMA_ANON);

                me->fs_base = TCB_INIT_VA;
                /* MSR_FS_BASE = 0xC0000100 (AMD/Intel 架构固定值) */
                wrmsr(0xC0000100u, TCB_INIT_VA);
                EXEC_TRACE("[exec] initial TCB: va=0x%lx pa=0x%lx (MSR_FS_BASE written)\n",
                           (unsigned long)TCB_INIT_VA, (unsigned long)tcb_pa);
            }
        }
    }

    EXEC_TRACE("[exec] entering user tid=%u\n", (unsigned)me->id);

    user_enter(entry, user_sp);          /* noreturn */
    __builtin_unreachable();
}

/* ===================================================================== */
/* SYS_waitpid                                                           */
/* ===================================================================== */

/*
 * WNOHANG: Linux 的数值是 1。内核头里还没有这个宏 (它属于 Linux ABI 头, 由
 * arch-cpu 维护), 所以这里带守卫地兜底定义 —— 将来那边补上, 本定义自动让位。
 */
#ifndef BANIX_WNOHANG
#define BANIX_WNOHANG 1u
#endif

long sys_waitpid(uint64_t pid_u, uint64_t status_uptr, uint64_t options,
                 uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a3; (void)a4; (void)a5;

    /*
     * options: **只认 WNOHANG(=1)**。
     *   WNOHANG: 有已结束的孩子 -> 立刻回收并返回 tid; **没有 -> 返回 0**
     *            (Linux 语义, **不是** -ECHILD)。shell 的 `wait -n`、init 的
     *            收割循环都靠它做非阻塞轮询, 拒绝它等于让那些程序走不到。
     *   其它位 (WUNTRACED / WCONTINUED / __WALL ...) 仍未实现 -> EINVAL (明确拒绝)。
     */
    if ((options & ~(uint64_t)BANIX_WNOHANG) != 0u)
        return BANIX_EINVAL;             /* 其余 options 未实现: 明确拒绝, 不假装支持 */

    int64_t pid = (int64_t)pid_u;

    if (pid == 0 || pid < -1)
        return BANIX_EINVAL;             /* 进程组语义未实现 (pid==0 与 pid<-1) */

    struct kthread *me = sched_current();

    if (me == NULL)
        return BANIX_EINVAL;

    struct child_record *r = child_record_find(me->id, pid);

    if (r == NULL) {
        /*
         * 【S1 2026-10-07 真机缺陷记录: fork 出来的孩子在这张表里查不到】
         *
         * 上面那张 `child_record` 表**只记 spawn 已结束的孩子** (本函数下面的原注释
         * 写得很清楚: "fork 出来的孩子是另一条线, 由 sched_take_dead_child() 在
         * SYS_wait(251) 里回收, 与这里互不相干")。
         * 但 Linux 侧 gcc 的 pex 是这样等的:
         *     wait4(pid, &status, 0, NULL)      <- 指定它刚 fork 的那一个
         * 真机读数 (LINUX_SYSCALL_TRACE):
         *     [nr] 61 a0=0x4 a1=0x62a270 a2=0x0 a3=0x0
         *     linux: nr=61 -> ret=-22 (EINVAL)
         *     gcc: fatal error: failed to get exit status: Invalid argument
         * (EINVAL 是旧 errno 映射表把 ECHILD 伪装出来的; 该表已补 ECHILD 映射。)
         *
         * ⇒ 修法: 落空时改用 **SYS_wait(251) 的同一条裁决** sched_take_dead_child(),
         *   把 fork 孩子的死亡记录也认领进来 —— 与既有语义**共用一处**, 不新造第二套。
         *
         * 【已知取舍, 如实写在这里】sched_take_dead_child() 是"任意一个死孩子",
         * 所以当调用方**指定 pid** 而它同时有多个已死孩子时, 可能收到另一个孩子。
         * 对 gcc 这类"单子进程工具"无影响 (它只等自己刚 fork 的那一个); 严格按 pid
         * 选择需要 sched 侧新增接口, 属后续工作。
         */
        int      code = 0;
        uint32_t dead = sched_take_dead_child(me->id, &code);

        if (dead != 0u) {
            if (status_uptr != 0) {
                int32_t st = (int32_t)(((uint32_t)code & 0xFFu) << 8);

                if (copy_to_user((void *)(uintptr_t)status_uptr, &st, sizeof st)
                        != BANIX_OK)
                    return BANIX_EFAULT;
            }

            return (long)dead;           /* 已回收的 fork 子进程 */
        }

        /*
         * 本表里**没有"已结束待回收"的孩子**。两种 options 的含义不同:
         *   WNOHANG -> 0  : "此刻没有可收的", 这是非阻塞轮询的正常结果;
         *   否则    -> ECHILD : 阻塞版没有可等的孩子。
         *
         * 【与既有裁决的关系, 别引入第二套语义】
         *   这张表**只记 spawn 已结束**的孩子 (记录由 child_record_add 在孩子结束
         *   时写入)。fork 出来的孩子是另一条线: 它们由 sched_take_dead_child() 在
         *   SYS_wait(251) 里回收, 与这里**互不相干**。所以返回 0 的准确含义是
         *   "**这张表此刻没有可收的**", 而不是"这个进程没有孩子" —— 它与
         *   sched_orphan_children() 把活孩子 reapable 置 true 那条孤儿裁决**不冲突**,
         *   也没有复制它的语义。
         */
        return (options & BANIX_WNOHANG) ? 0 : BANIX_ECHILD;
    }

    if (status_uptr != 0) {
        int32_t status = r->code;        /* 阶段 6: status 就是退出码本身 (见 proc.h) */

        int rc = copy_to_user((void *)(uintptr_t)status_uptr, &status, sizeof status);

        if (rc != BANIX_OK)
            return rc;                   /* 写不进去就不回收: 调用方修正指针后还能再查 */
    }

    uint32_t child = r->child;

    r->used = 0;                         /* 一个孩子只能被回收一次 */

    return (long)child;
}

/* ===================================================================== */
/* 阶段 7: fork 出来的孩子的簿记 + SYS_wait(251) / SYS_getppid(29)        */
/* ===================================================================== */

/*
 * fork 的孩子表。
 *
 * 为什么自己记一份: `sched_take_dead_child(parent, &code)` 能回收**已退出**的僵尸,
 * 但它返回 0 时无法区分两种完全不同的情形 —— "一个孩子都没有" (要回 ECHILD) 与
 * "孩子还活着" (要继续阻塞等)。而 sched.h 没有暴露"我还有几个孩子"的查询。
 * 于是: fork 成功时在这里登记一条, wait 成功回收时删掉一条; 本表里我的记录数为 0
 * 就是 ECHILD 的判据。
 *
 * 只登记 **fork** 的孩子: spawn 的孩子在 sys_spawn 内部就 join 掉了 (也没设
 * parent_id), 它们归上面 child_record (waitpid 25) 那张表管。两张表各管一条路径,
 * 不要合并 —— 合并会让"已回收"和"还活着"两种状态混在一个字段里。
 */
struct fork_kid {
    uint32_t parent;
    uint32_t child;
    uint8_t  used;
};

static struct fork_kid g_fork_kids[PROC_MAX_CHILD_RECORDS];

/* 内部接口 (exec/fork.c 用; 遵循本文件既有惯例, 不进任何头文件) */
void     proc_note_fork_child(uint32_t parent, uint32_t child);
void     proc_forget_fork_child(uint32_t parent, uint32_t child);
uint32_t proc_live_fork_children(uint32_t parent);

void proc_note_fork_child(uint32_t parent, uint32_t child)
{
    for (uint32_t i = 0; i < PROC_MAX_CHILD_RECORDS; i++) {
        if (!g_fork_kids[i].used) {
            g_fork_kids[i].parent = parent;
            g_fork_kids[i].child  = child;
            g_fork_kids[i].used   = 1;
            return;
        }
    }

    /* 表满: 顶掉同一个父亲最旧的一条, 免得 wait 永远等不到这个孩子 */
    for (uint32_t i = 0; i < PROC_MAX_CHILD_RECORDS; i++) {
        if (g_fork_kids[i].parent == parent) {
            kprintf("proc: fork child table full, dropping tid %u of tid %u\n",
                    (unsigned)g_fork_kids[i].child, (unsigned)parent);
            g_fork_kids[i].child = child;
            return;
        }
    }

    kprintf("proc: fork child table full; wait(%u) may report ECHILD\n",
            (unsigned)child);
}

void proc_forget_fork_child(uint32_t parent, uint32_t child)
{
    for (uint32_t i = 0; i < PROC_MAX_CHILD_RECORDS; i++) {
        if (g_fork_kids[i].used && g_fork_kids[i].parent == parent
                && g_fork_kids[i].child == child) {
            g_fork_kids[i].used = 0;
            return;
        }
    }
}

uint32_t proc_live_fork_children(uint32_t parent)
{
    uint32_t n = 0;

    for (uint32_t i = 0; i < PROC_MAX_CHILD_RECORDS; i++) {
        if (g_fork_kids[i].used && g_fork_kids[i].parent == parent)
            n++;
    }

    return n;
}

/*
 * 阻塞等待的条件函数。
 * **恒为假是刻意的**: waitqueue.h 要求 cond 无副作用且可重复调用, 而"有没有僵尸"
 * 只能靠 sched_take_dead_child() 去**收** (有副作用 —— 收掉一个就没了), 不能放在
 * cond 里反复调。所以真正的"再查一次"发生在下面每段超时醒来之后。
 * (子进程退出时 sched 会 wake_all(me->wait_children_wq), 那只是提示; 判定永远靠重新收。)
 */
static int wait_never(void *ctx)
{
    (void)ctx;
    return 0;
}

/* 每一段最多睡多久 (tick)。10 tick = 100ms: 最坏 100ms 发现一次子进程退出。 */
#define WAIT_CHILD_SLICE_TICKS 10ull

/*
 * SYS_wait(status_ptr) -> 被回收的子 tid; 没有孩子 -> -BANIX_ECHILD。
 *
 * 语义 (include/banix/syscall.h 的 251):
 *   - **阻塞**直到有子进程退出 (回收条件: parent_id == 自己 && state == KT_DEAD);
 *   - status 写回的是**裸退出码**, 不做 POSIX 的 `<<8` (理由见 syscall.h);
 *   - 只等"自己的任意一个孩子"; 按 pid 选是 waitpid(25) 的语义。
 *
 * 回收动作**整体交给 sched_take_dead_child()**: 它返回的只是一个 pid 与退出码,
 * 不带任何指针 —— 因为 sched_find_by_id() 拿到的 TCB 指针在关抢占前就可能失效
 * (拿着它去收 = UAF), 而释放内核栈/TCB 是调度器的私事 (见 sched.h 的说明)。
 */
long sys_wait(uint64_t status_uptr, uint64_t a1, uint64_t a2, uint64_t a3,
              uint64_t a4, uint64_t a5)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;

    struct kthread *me = sched_current();

    if (me == NULL)
        return BANIX_EINVAL;

    /*
     * 先把 status 的**可写性**验掉再收子进程。
     *
     * 为什么不能"收完再写": sched_take_dead_child() 一旦返回, 那个僵尸的内核栈与
     * TCB 就已经被释放, 退出码**收不回来**了。若那时才发现用户指针非法, 调用方就
     * 永远拿不到状态 —— 这正是 waitpid 那条纪律要避免的 (它靠"先查表 -> 写回 ->
     * 成功后才删"做到; 这里回收是不可逆的, 所以改成"先验可写 -> 再收")。
     * 探针写进去的 0 随后会被真实退出码覆盖。
     */
    if (status_uptr != 0) {
        int32_t probe = 0;
        int rc = copy_to_user((void *)(uintptr_t)status_uptr, &probe, sizeof probe);

        if (rc != BANIX_OK)
            return rc;                   /* 一个孩子都还没收, 状态零丢失 */
    }

    for (;;) {
        int      code = 0;
        uint32_t pid  = sched_take_dead_child(me->id, &code);

        if (pid != 0) {
            proc_forget_fork_child(me->id, pid);

            if (status_uptr != 0) {
                int32_t status = (int32_t)code;   /* 裸退出码 */

                int rc = copy_to_user((void *)(uintptr_t)status_uptr, &status,
                                      sizeof status);

                if (rc != BANIX_OK)
                    return rc;       /* 僵尸已回收, 状态没写回: 已在上面注释里说明 */
            }

            return (long)pid;
        }

        if (proc_live_fork_children(me->id) == 0)
            return BANIX_ECHILD;         /* 没有任何活着的孩子 -> 立即返回 */

        /*
         * 有孩子在跑: 睡一段再收一次。子进程退出时 sched 会 wake_all 本队列,
         * 但 cond 恒假, 所以真正唤醒这一轮的是**超时** —— 见 wait_never 的说明。
         */
        (void)wait_event_timeout(&me->wait_children_wq, wait_never, NULL,
                                 WAIT_CHILD_SLICE_TICKS);
    }
}

/*
 * SYS_getppid() -> 父 tid; 无父 (init / boot / 内核线程) -> 0。
 * parent_id 由 exec/fork.c 在关抢占的窗口里挂上; 这里只读, 不需要任何锁:
 * 线程自己的 parent_id 在它活着的期间不会被别人改。
 */
long sys_getppid(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                 uint64_t a4, uint64_t a5)
{
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;

    struct kthread *me = sched_current();

    if (me == NULL)
        return BANIX_EINVAL;

    return (long)me->parent_id;
}
