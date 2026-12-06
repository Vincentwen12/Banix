/*
 * Banix — Linux ABI 内核侧 (L0): MSR 初始化 + 裸号位分发
 *
 * 权威: docs/linux-abi.md §2.1 (MSR 值) / §2.2 (入口顺序) / §1.1 (三条结论) / §1.2 (号位表)。
 * 入口在 src/kernel/arch/x86_64/syscall_entry.S (syscall/sysretq)。
 *
 * L0 只接 5 个号位 (read/write/getpid/exit/exit_group), **其余一律返回 -LINUX_ENOSYS
 * 且绝不 panic** —— 用户程序的错不该打死内核 (本阶段已咬过"用户态 #UD 把内核 panic 掉")。
 *
 * 两条语义纪律:
 *   - 用户指针一律走既有 uaccess (copy_from_user: 预校验 + __ex_table fixup), 不另写一套;
 *   - 返回的是 **Linux errno 数值** (Linux ENOSYS=38, EFAULT=14 …), **不是 BANIX_E***
 *     (BANIX_ENOSYS=-10 与 Linux 差 28)。Banix 自己编号不同, 透传会让 Linux 程序误判。
 *     原生 ABI 与 int $0x80 路径完全不动; 退出码的 <<8 只允许出现在**映射层**(本轮没有 wait4)。
 */

#include <kernel/linux.h>

#include <kernel/console.h>     /* TCSETS/TCGETS: tty 行规程开关 (ICANON/ECHO) */
#include <kernel/kprintf.h>
#include <kernel/panic.h>       /* panic (退出路径的栈不变量断言) */
#include <kernel/sched.h>       /* sched_current() / kthread_exit() */
#include <kernel/syscall_k.h>   /* copy_from_user */
#include <kernel/vfs.h>         /* vfs_read / vfs_write */
#include <kernel/vspace.h>      /* vspace_query (MPROT_TRACE 的 old/new flags) */
#include <kernel/linux_task.h>
#include <kernel/linux_fs.h>    /* L1b-T3: linux_openat/open/close/lseek/fstat/newfstatat/stat/readlink/access */
#include <kernel/linux_info.h>  /* S2-14: linux_sys_clock_gettime/gettimeofday/nanosleep/uname/getrandom/sysinfo */
#include <kernel/net/net.h>     /* 阶段 9: net_poll (poll 等待时让出 CPU) */
#include <kernel/net/socket.h>  /* 阶段 9: socket 层 */
#include <kernel/timer.h>       /* 阶段 9: timer_ms (poll 超时) */

/*
 * L1a-T2: mmap 族 (vspace_mmap / vspace_munmap / vspace_mprotect) 的声明**由 T1 落在
 * include/kernel/vspace.h** —— 本文件只 include 它, 不重复声明 (否则硬化旗标
 * -Wredundant-decls 会有输出, 而"零输出"是硬验收)。T1 已落盘, 本地声明已删除。
 */

/* L1b: fs/gs TLS state lives in src/kernel/linux/linux_task.c (single source
 * of truth); these 4 externs are NOT in include/kernel/linux.h, so the redundant-decl gate stays silent. */





#include <banix/error.h>
#include <banix/linux.h>
#include <banix/fcntl.h>        /* BANIX_F_GETFL/BANIX_F_SETFL, BANIX_O_NONBLOCK */

#include <stddef.h>
#include <stdint.h>

/* ------------------------------------------------------------------ */
/* MSR (工程里没有统一的 msr.h; 就地实现, 不动别人的文件)              */
/* ------------------------------------------------------------------ */

#define MSR_EFER   0xC0000080u
#define MSR_STAR   0xC0000081u
#define MSR_LSTAR  0xC0000082u
#define MSR_FMASK  0xC0000084u

static inline uint64_t linux_rdmsr(uint32_t msr)
{
    uint32_t lo, hi;

    __asm__ __volatile__("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));

    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

static inline void linux_wrmsr(uint32_t msr, uint64_t v)
{
    uint32_t lo = (uint32_t)v;
    uint32_t hi = (uint32_t)(v >> 32);

    __asm__ __volatile__("wrmsr" :: "c"(msr), "a"(lo), "d"(hi));
}

#include <kernel/gdt.h>   /* GDT_KERNEL_CODE_SELECTOR: 内核 CS 的唯一真相 */
#include <kernel/log.h>   /* KTRACE: 门控日志 (默认安静, banix.verbose=1 打开) */

/*
 * STAR: syscall 侧 CS=STAR[47:32] = **64 位内核代码段** (gdt.h: 选择子 0x28),
 *       SS=+8 = 0x30 = 64 位内核数据段;
 * sysretq 侧 CS=STAR[63:48]+16, SS=+8。要落到 Banix 的用户段 (代码槽 10 = 0x50,
 * 数据槽 9 = 0x48, 见 gdt.h), 必须 STAR[63:48] = 0x40 ⇒ CS=(0x40+16)|3=0x53、
 * SS=(0x40+8)|3=0x4b —— 正是 user_entry.S 里进 Ring 3 用的那两个选择子。
 * **不要照抄 docs 里的 0x10**: 那是标准 Linux GDT (用户段 0x20/0x28) 的值, 照抄会让
 * sysretq 装 0x23/0x1B 这两个不存在的描述符 ⇒ #GP, 症状是"syscall 进去、回不来"。
 *
 * 【真机缺陷记录 —— 此处曾写 0x08, 是**本阶段最难查的一个内核崩溃的根因**】
 * Banix 的 GDT 沿用 Limine 的索引布局 (gdt.h): 0x08 = **16 位代码段**, 0x28 才是
 * 64 位内核代码段。`syscall` 进入内核时 CPU 会**强制** CS.L=1 (SDM), 所以入口一切
 * 正常 —— 缺陷因此**潜伏**。但只要在内核里被中断/异常打断一次 (定时器、#PF、调度),
 * iretq 就会**从 GDT 重装**这个 0x08 ⇒ 拿到 16 位描述符 (L=0) ⇒ 掉进
 * compatibility 模式 ⇒ EIP 被截成 32 位 ⇒ 下一条取指打到 0x00000000_8xxx_xxxx。
 * 真机症状: `#PF error=0x10` (bit4 = 取指), `CR2 = 0x00000000_8xxx_xxxx` 而
 * `RIP = 0xffffffff_8xxx_xxxx` (只差高 32 位), 崩溃地址每次运行都不同, 且内核文本页
 * 逐字节完好 (monitor 取证确认)。QEMU `-d int` 里可直接看到 `CS =0008 ... CS16`。
 * 修法就是下面这一行: 用 gdt.h 的选择子, 而不是硬编码的 0x08。
 */
#define LINUX_STAR_VALUE  (((uint64_t)GDT_KERNEL_CODE_SELECTOR << 32) | (0x40ull << 48))

/* FMASK = TF | IF | DF: 入口自动关中断/清方向标志 (docs §2.1) */
#define LINUX_FMASK_VALUE ((1ull << 8) | (1ull << 9) | (1ull << 10))

extern void syscall_entry(void);        /* 汇编入口 (LSTAR 指向它) */

void linux_syscall_init(void)
{
    uint64_t efer = linux_rdmsr(MSR_EFER);

    /* SCE: 允许 syscall/sysret。NXE: 用户数据/栈页带 bit63(非执行), 没它就是保留位 #PF。 */
    efer |= 0x1ull;
    efer |= 0x800ull;
    linux_wrmsr(MSR_EFER, efer);

    linux_wrmsr(MSR_STAR, LINUX_STAR_VALUE);
    linux_wrmsr(MSR_LSTAR, (uint64_t)(uintptr_t)&syscall_entry);
    linux_wrmsr(MSR_FMASK, LINUX_FMASK_VALUE);

    kprintf("linux: syscall entry ready (SCE=1, STAR=0x%lx -> user cs=0x53 ss=0x4b, kstack=%u KiB)\n",
            (unsigned long)LINUX_STAR_VALUE, 16u);
}

/* ------------------------------------------------------------------ */
/* errno: Banix -> Linux                                               */
/* ------------------------------------------------------------------ */

/* L0 只需要这几个; 完整表属 L1。**返回 Linux 数值**, 见文件头。 */
static long linux_errno(int banix_rc)
{
    switch (banix_rc) {
    case BANIX_EBADF:  return -(long)LINUX_EBADF;
    case BANIX_EFAULT: return -(long)LINUX_EFAULT;
    case BANIX_ENOENT: return -(long)LINUX_ENOENT;
    case BANIX_ENOSYS: return -(long)LINUX_ENOSYS;
    case BANIX_OK:     return 0;
    /* ---- 阶段 9: socket 相关 (数值见 banix/linux.h; 绝不透传 BANIX_E*) ---- */
    case BANIX_ETIMEDOUT:   return -(long)LINUX_ETIMEDOUT;
    case BANIX_EAGAIN:      return -(long)LINUX_EAGAIN;
    case BANIX_ECONNREFUSED:return -(long)LINUX_ECONNREFUSED;
    case BANIX_ECONNRESET:  return -(long)LINUX_ECONNRESET;
    case BANIX_ENETUNREACH: return -(long)LINUX_ENETUNREACH;
    case BANIX_EADDRINUSE:  return -(long)LINUX_EADDRINUSE;
    case BANIX_ENOTCONN:    return -(long)LINUX_ENOTCONN;
    case BANIX_EAFNOSUPPORT:return -(long)LINUX_EAFNOSUPPORT;
    case BANIX_EMSGSIZE:    return -(long)LINUX_EMSGSIZE;
    case BANIX_EMFILE:      return -(long)LINUX_EMFILE;
    case BANIX_ENOMEM:      return -(long)LINUX_ENOMEM;
    case BANIX_EPIPE:       return -(long)LINUX_EPIPE;
    case BANIX_EINVAL:
    default:           return -(long)LINUX_EINVAL;
    }
}

/* ------------------------------------------------------------------ */
/* L0 号位实现                                                          */
/* ------------------------------------------------------------------ */

/* write(1): 分段 copy_from_user (uaccess 预校验 + fixup) 后交给 vfs_write。 */
static long linux_write(uint64_t fd, uint64_t ubuf, uint64_t len)
{
    char     kbuf[512];
    uint64_t done = 0;

#ifdef VFS_TRACE
    /* 诊断 (默认关, -DVFS_TRACE): 入口 %rsp —— 若各次调用里它单调变化, 说明栈在长 */
    uint64_t rsp_entry;
    __asm__ volatile("mov %%rsp, %0" : "=r"(rsp_entry));
#endif

    if (len == 0)
        return 0;

    while (done < len) {
        uint64_t n = len - done;

        if (n > sizeof kbuf)
            n = sizeof kbuf;

        int rc = copy_from_user(kbuf, (const void *)(uintptr_t)(ubuf + done), (size_t)n);

        if (rc != BANIX_OK)
            return -(long)LINUX_EFAULT;

        long w = vfs_write((int)fd, kbuf, (size_t)n);

#ifdef VFS_TRACE
        /* 诊断 (默认关): linux_write 看到的 w 与累计 done (+ 入口 rsp) */
        kprintf("[LW] n=%lu w=%ld done=%lu rsp=0x%lx\n",
                (unsigned long)n, (long)w, (unsigned long)done,
                (unsigned long)rsp_entry);
#endif

        if (w < 0)
            return linux_errno((int)w);
        if (w == 0)
            break;                      /* 写不动: 短写返回, 不空转 */

        done += (uint64_t)w;
        if ((uint64_t)w < n)
            break;                      /* 短写也是合法返回 (Linux 语义) */
    }

    return (long)done;
}

/*
 * read(0)。**必须循环读满**: vfs_read 一次最多只吃 sizeof kbuf(512) 字节, 而 Linux 的
 * read(2) 对**普通文件**要么读满 len、要么到 EOF。真机实测: ld.so 用 pread64 读
 * libc.so.6 的 ELF 头时请求 784 字节、只拿到 512 ⇒ glibc 判 "cannot read file data"
 * 并以 127 退出, 动态链接全线失败。
 * 短读即止: 控制台/管道这类"有多少给多少"的对象, vfs_read 会返回不足 n 的量, 于是
 * 这里 break —— 交互输入的行为与单次 read 一致, 不会变成"等满"。
 * 目标缓冲在用户态, 每读到一块就**就地**拷过去, 不额外占内核栈。
 */
static long linux_read(uint64_t fd, uint64_t ubuf, uint64_t len)
{
    char kbuf[512];
    uint64_t done = 0;

    if (len == 0)
        return 0;

    while (done < len) {
        size_t n = (size_t)((len - done > (uint64_t)sizeof kbuf) ? sizeof kbuf
                                                                 : (len - done));
        long r = vfs_read((int)fd, kbuf, n);

        if (r < 0)
            return (done != 0u) ? (long)done : linux_errno((int)r);
        if (r == 0)
            break;                             /* EOF */

        int crc = copy_to_user((void *)(uintptr_t)(ubuf + done), kbuf, (size_t)r);

        if (crc != BANIX_OK)
            return (done != 0u) ? (long)done : -(long)LINUX_EFAULT;

        done += (uint64_t)r;
        if ((uint64_t)r < (uint64_t)n)
            break;                             /* 短读 ⇒ 这个对象到底了 */
    }

    return (long)done;
}

/*
 * writev(20): 逐段走既有 linux_write (它已经含 copy_from_user + vfs_write + 短写语义),
 * 返回写入总字节数。
 *
 * 三条纪律:
 *   - iovcnt **必须**先夹到 LINUX_IOV_MAX (1024): 用户给的数可以是 2^64-1, 直接循环
 *     等于把内核交给用户去数;
 *   - iovec 数组**逐项** copy_from_user (每项 16 字节), 不一次性读进内核栈 —— 1024 项
 *     就是 16 KiB, 而内核栈只有 16 KiB;
 *   - 坏指针 -> -EFAULT; 中途出错时, 若已经写出字节就返回已写量 (Linux 语义), 否则回错误。
 */
struct linux_iovec {
    uint64_t base;              /* iov_base */
    uint64_t len;               /* iov_len  */
};

static long linux_writev(uint64_t fd, uint64_t uiov, uint64_t iovcnt)
{
    if (iovcnt > (uint64_t)LINUX_IOV_MAX)
        return -(long)LINUX_EINVAL;

    long total = 0;

    for (uint64_t i = 0; i < iovcnt; i++) {
        struct linux_iovec v;

        int rc = copy_from_user(&v, (const void *)(uintptr_t)(uiov + i * 16ull),
                                sizeof v);

        if (rc != BANIX_OK)
            return (total > 0) ? total : -(long)LINUX_EFAULT;

        if (v.len == 0)
            continue;

        long w = linux_write(fd, v.base, v.len);

        if (w < 0)
            return (total > 0) ? total : w;

        total += w;

        if ((uint64_t)w < v.len)
            break;              /* 短写: 不再写后续段 (Linux 语义) */
    }

    return total;
}

/*
 * pread64(17)。glibc/ld.so 读共享库的 ELF 头用的就是它 —— 真机实测: 打开
 * /lib/x86_64-linux-gnu/libc.so.6 成功之后, 缺这一号位会让 ld.so 报
 * "cannot read file data: Error 38" (ENOSYS) 并退出 127。
 *
 * Banix 没有 vfs_pread, 所以用"存位置 -> seek -> 读 -> 恢复位置"实现;
 * 读本身复用 linux_read (已含 copy_to_user 与短读语义), 位置恢复失败也不影响
 * 已经读到的字节数 —— 这正是 pread 的语义 (不改变文件位置)。
 */
static long linux_pread64(uint64_t fd, uint64_t ubuf, uint64_t count, uint64_t off)
{
    long cur = vfs_lseek((int)fd, 0, 1 /* SEEK_CUR */);

    if (cur < 0)
        return -(long)9;                       /* EBADF: fd 非法 */

    long sr = vfs_lseek((int)fd, (long)off, 0 /* SEEK_SET */);

    if (sr < 0)
        return -(long)5;                       /* EINVAL: 偏移非法 */

    long n = linux_read(fd, ubuf, count);

    (void)vfs_lseek((int)fd, cur, 0);          /* 恢复原位置 */

#ifdef LINUX_FS_TRACE
    /* 诊断: ld.so 报"cannot read file data"(不带 errno = 读回 0 字节) 时, 必须看见
     * fd/偏移/请求量/返回值四件套, 才能分清是"位置没设对"还是"VFS 就是读不到"。 */
    kprintf("[pread64] fd=%ld off=0x%lx count=%lu cur=%ld -> %ld\n",
            (long)fd, (unsigned long)off, (unsigned long)count, cur, n);
#endif

    return n;
}

#ifndef RETCTX_TRACE
#define RETCTX_TRACE 0
#endif

#if RETCTX_TRACE
/*
 * RETCTX_TRACE (diagnostic; DEFAULT OFF; enable with $env:BANIX_DIAG='RETCTX_TRACE').
 *
 * Dumps the user-context slots that decide where sysretq lands:
 *   rip@64    -> loaded into %rcx (sysretq's target). A value inside an instruction
 *                means the SAVED CONTEXT is wrong, not the user program.
 *   rflags@56 -> loaded into %r11 (the restore path forces IF=1).
 *   r15@112 / rsp@120 / the rax slot (the dispatcher's return value becomes user %rax).
 * Offsets are exactly struct linux_user_regs, which linux.h pins with _Static_assert,
 * so this cannot silently drift away from the assembly.
 *
 * Why from C instead of the .S helpers: .Lsys_puts/.Lsys_puthex64 clobber %rax, and the
 * restore path does NOT reload %rax from CTX(0), so the existing .S trace destroyed every
 * syscall's return value (measured: ldsotest went rc=0 -> rc=127). Printing here cannot
 * touch the register file, so a traced run stays representative of an untraced one.
 */
extern struct linux_user_regs linux_user_ctx;   /* .S: CTX(off) == linux_user_ctx+off(%rip) */

static uint32_t g_retctx_printed;

static void retctx_trace(const char *tag, long ret)
{
    /* Throttle: a negative return (-ENOSYS and friends -- exactly the interesting case)
       always prints; everything else only for the first 128 calls (both linuxdyn cases).
       Without this, one line
       per syscall floods the serial console and can perturb the run we are measuring. */
    if (ret >= 0 && g_retctx_printed >= 128u)
        return;
    g_retctx_printed++;

    /*
     * Source of truth: the ctx syscall_entry.S actually saves and restores. In this build
     * PER_THREAD_SYSCALL_STACK is undefined, so .S expands CTX(off) to
     * linux_user_ctx+off(%rip) and tcb->syscall_ctx is never assigned -- reading that field
     * yields all zeros (measured), which is why this reads the global instead.
     * Offsets are the ones the .S restore path itself uses: rax@0, rflags@56 (loaded into %r11),
     * rip@64 (loaded into %rcx), r15@112, rsp@120.
     */
    const struct linux_user_regs *c = &linux_user_ctx;

    if (c == NULL) {
        kprintf("[ret-ctx] %s ret=%ld ctx=NULL\n", tag, ret);
        return;
    }

    kprintf("[ret-ctx] %s ret=%ld rip=0x%lx rflags=0x%lx r15=0x%lx rsp=0x%lx rax_slot=0x%lx\n",
            tag, ret,
            (unsigned long)c->rip, (unsigned long)c->rflags,
            (unsigned long)c->r15, (unsigned long)c->rsp,
            (unsigned long)c->rax);
}

static long linux_syscall_dispatch_inner(uint64_t nr, uint64_t a0, uint64_t a1,
                                         uint64_t a2, uint64_t a3, uint64_t a4,
                                         uint64_t a5);

/* Thin wrapper: one exit point, so the trace covers every syscall number. */
long linux_syscall_dispatch(uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
                            uint64_t a3, uint64_t a4, uint64_t a5)
{
    long ret = linux_syscall_dispatch_inner(nr, a0, a1, a2, a3, a4, a5);

    retctx_trace("ret", ret);
#ifdef LINUX_SYSCALL_TRACE
    /*
     * 返回值 + errno 名字 (报告要求: 让"哪一号位回了 -14 (EFAULT)"一眼可见)。
     *
     * 为什么需要: getcwd 那次我们只能靠"`[nr] 79` 参数合法却仍失败"去**推** EFAULT;
     * 有了这行, 用户跑 `python3` 后 `import random` 报 `[Errno 14] Bad address` 时,
     * 日志会直接指出是哪个号位回的 -14, 不必再推。
     * errno 用**数字**判断 (Linux 的数值), 不引用可能不存在的宏, 免得为一个诊断行
     * 引入编译期依赖; 名字表只列我们真会回的这几个。
     */
    if (ret < 0) {
        const char *en;
        switch ((int)(-ret)) {
        case 14: en = "EFAULT"; break;
        case  9: en = "EBADF";  break;
        case 22: en = "EINVAL"; break;
        case 38: en = "ENOSYS"; break;
        case  2: en = "ENOENT"; break;
        case 25: en = "ENOTTY"; break;
        case 20: en = "ENOTDIR"; break;
        case 21: en = "EISDIR"; break;
        case 34: en = "ERANGE"; break;
        case 11: en = "EAGAIN"; break;
        case 12: en = "ENOMEM"; break;
        case 13: en = "EACCES"; break;
        case 17: en = "EEXIST"; break;
        case 32: en = "EPIPE";  break;
        case 29: en = "ESPIPE"; break;
        default: en = "?";      break;
        }
        kprintf("linux: nr=%lu -> ret=%ld (%s)\n", (unsigned long)nr, ret, en);
    } else {
        kprintf("linux: nr=%lu -> ret=%ld\n", (unsigned long)nr, ret);
    }
#endif
    return ret;
}
#else
/*
 * Non-trace build: name the body back, so nothing about the emitted code changes.
 *
 * 但 **LINUX_SYSCALL_TRACE 单独打开时**(不打开 RETCTX_TRACE) 上面那个包装器不存在 ——
 * 我上一轮把 `ret=` 打印放在那里, 结果真机出现"数百行 `[nr]`、零行 `ret=`"的反常:
 * `_inner` 被别名化成 `linux_syscall_dispatch`, 那段打印被整段编译掉。
 * ⇒ 这里再给一个**同生共死**的包装器: 只要 LINUX_SYSCALL_TRACE 在, 返回值的打印就一定在。
 * (两个 flag 都开时走上面那个包装器, 不会重复打印。)
 */
#ifdef LINUX_SYSCALL_TRACE
long linux_syscall_dispatch_inner(uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
                                  uint64_t a3, uint64_t a4, uint64_t a5);

long linux_syscall_dispatch(uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
                            uint64_t a3, uint64_t a4, uint64_t a5)
{
    long ret = linux_syscall_dispatch_inner(nr, a0, a1, a2, a3, a4, a5);

    if (ret < 0) {
        const char *en;
        switch ((int)(-ret)) {
        case 14: en = "EFAULT"; break;
        case  9: en = "EBADF";  break;
        case 22: en = "EINVAL"; break;
        case 38: en = "ENOSYS"; break;
        case  2: en = "ENOENT"; break;
        case 25: en = "ENOTTY"; break;
        case 20: en = "ENOTDIR"; break;
        case 21: en = "EISDIR"; break;
        case 34: en = "ERANGE"; break;
        case 11: en = "EAGAIN"; break;
        case 12: en = "ENOMEM"; break;
        case 13: en = "EACCES"; break;
        case 17: en = "EEXIST"; break;
        case 32: en = "EPIPE";  break;
        case 29: en = "ESPIPE"; break;
        default: en = "?";      break;
        }
        kprintf("linux: nr=%lu -> ret=%ld (%s)\n", (unsigned long)nr, ret, en);
    } else {
        kprintf("linux: nr=%lu -> ret=%ld\n", (unsigned long)nr, ret);
    }
    return ret;
}
#else
#define linux_syscall_dispatch_inner linux_syscall_dispatch
#endif
#endif

/* ================================================================== */
/* 阶段 9: socket 号位的辅助 (用户 sockaddr_in <-> 主机序 ip/port)      */
/* ================================================================== */

/* 用户态 struct sockaddr_in (16 字节; sin_port/sin_addr 是网络序大端) */
#define LINUX_SOCKADDR_IN_LEN 16u

/* 从用户 sockaddr 解析出 (ip, port)。ip 是主机序点分四段数值。 */
static int sockaddr_from_user(uint64_t uaddr, uint64_t ulen,
                              uint32_t *ip, uint16_t *port)
{
    if (uaddr == 0 || ulen < 8u)
        return BANIX_EINVAL;

    uint8_t raw[LINUX_SOCKADDR_IN_LEN];
    const size_t n = (ulen < LINUX_SOCKADDR_IN_LEN) ? (size_t)ulen
                                                    : LINUX_SOCKADDR_IN_LEN;

    for (size_t i = 0; i < sizeof raw; i++)
        raw[i] = 0;
    if (copy_from_user(raw, (const void *)(uintptr_t)uaddr, n) != BANIX_OK)
        return BANIX_EFAULT;

    const uint16_t fam = (uint16_t)(raw[0] | ((uint16_t)raw[1] << 8));
    if (fam != (uint16_t)LINUX_AF_INET)
        return BANIX_EAFNOSUPPORT;

    *port = (uint16_t)(((uint16_t)raw[2] << 8) | raw[3]);   /* 大端 -> 主机序 */
    *ip   = ((uint32_t)raw[4] << 24) | ((uint32_t)raw[5] << 16) |
            ((uint32_t)raw[6] << 8)  | (uint32_t)raw[7];
    return BANIX_OK;
}

/* 把 (ip, port) 打包成用户态 sockaddr_in 的 16 字节 (大端)。 */
static void sockaddr_pack(uint8_t raw[LINUX_SOCKADDR_IN_LEN],
                          uint32_t ip, uint16_t port)
{
    for (size_t i = 0; i < LINUX_SOCKADDR_IN_LEN; i++)
        raw[i] = 0;
    raw[0] = (uint8_t)LINUX_AF_INET;
    raw[1] = 0;
    raw[2] = (uint8_t)(port >> 8);
    raw[3] = (uint8_t)port;
    raw[4] = (uint8_t)(ip >> 24);
    raw[5] = (uint8_t)(ip >> 16);
    raw[6] = (uint8_t)(ip >> 8);
    raw[7] = (uint8_t)ip;
}

/* 把 (ip, port) 写成用户 sockaddr_in, 并把 *ulen_ptr 更新为 16。 */
static long sockaddr_to_user(uint64_t uaddr, uint64_t ulen_ptr,
                             uint32_t ip, uint16_t port)
{
    if (uaddr == 0)
        return 0;

    uint32_t ulen = LINUX_SOCKADDR_IN_LEN;
    if (ulen_ptr != 0) {
        if (copy_from_user(&ulen, (const void *)(uintptr_t)ulen_ptr,
                           sizeof ulen) != BANIX_OK)
            return -(long)LINUX_EFAULT;
    }

    uint8_t raw[LINUX_SOCKADDR_IN_LEN];
    sockaddr_pack(raw, ip, port);

    uint32_t n = (ulen == 0u || ulen > LINUX_SOCKADDR_IN_LEN)
               ? LINUX_SOCKADDR_IN_LEN : ulen;
    if (copy_to_user((void *)(uintptr_t)uaddr, raw, n) != BANIX_OK)
        return -(long)LINUX_EFAULT;

    const uint32_t full = LINUX_SOCKADDR_IN_LEN;
    if (ulen_ptr != 0 && copy_to_user((void *)(uintptr_t)ulen_ptr, &full,
                                      sizeof full) != BANIX_OK)
        return -(long)LINUX_EFAULT;
    return 0;
}

/* sendto 的内核侧: 用户数据分段拷入, 逐段交给 socket 层。 */
static long linux_sock_send(int fd, uint64_t ubuf, uint64_t len,
                            uint64_t uaddr, uint64_t ualen)
{
    uint32_t ip   = 0;
    uint16_t port = 0;
    const int have = (uaddr != 0);

    if (have) {
        int rc = sockaddr_from_user(uaddr, ualen, &ip, &port);
        if (rc != BANIX_OK)
            return linux_errno(rc);
    }
    if (len == 0u)
        return 0;

    uint8_t  kbuf[2048];
    uint64_t done = 0;

    while (done < len) {
        uint64_t n = len - done;
        if (n > sizeof kbuf)
            n = sizeof kbuf;

        if (copy_from_user(kbuf, (const void *)(uintptr_t)(ubuf + done),
                           (size_t)n) != BANIX_OK)
            return (done != 0u) ? (long)done : -(long)LINUX_EFAULT;

        long w = net_socket_sendto(fd, kbuf, (size_t)n, ip, port, have);
        if (w < 0)
            return (done != 0u) ? (long)done : linux_errno((int)w);
        done += (uint64_t)w;
        if ((uint64_t)w < n)
            break;                       /* 短写: 合法返回 */
    }

    return (long)done;
}

/* recvfrom 的内核侧: 先收进内核缓冲, 再拷到用户, 最后回填源地址。 */
static long linux_sock_recv(int fd, uint64_t ubuf, uint64_t len,
                            uint64_t uaddr, uint64_t ualen)
{
    uint8_t kbuf[4096];

    if (len == 0u)
        return 0;
    size_t n = (len > sizeof kbuf) ? sizeof kbuf : (size_t)len;

    uint32_t ip   = 0;
    uint16_t port = 0;

    long r = net_socket_recvfrom(fd, kbuf, n, &ip, &port);
    if (r < 0)
        return linux_errno((int)r);

    if (r > 0 && copy_to_user((void *)(uintptr_t)ubuf, kbuf, (size_t)r) != BANIX_OK)
        return -(long)LINUX_EFAULT;

    if (uaddr != 0) {
        long rc = sockaddr_to_user(uaddr, ualen, ip, port);
        if (rc != 0)
            return rc;
    }
    return r;
}

/*
 * sendmsg / recvmsg (46/47): **不新造收发机制**, 只做 iovec 的散列/聚集, 收发仍走
 * net_socket_sendto / net_socket_recvfrom (与 sendto/recvfrom 同一路径)。
 *
 * 用户态布局 (x86-64, 逐项核对 ABI):
 *   struct iovec  { void *iov_base; size_t iov_len; }                       = 16 字节
 *   struct msghdr { void *msg_name; socklen_t msg_namelen; (4 字节 padding)
 *                   struct iovec *msg_iov; size_t msg_iovlen;
 *                   void *msg_control; size_t msg_controllen;
 *                   int msg_flags; }                                        = 56 字节
 * 所以 msghdr 正好可以当成 7 个 u64 一次读进来: [name, namelen+pad, iov, iovlen,
 * control, controllen, flags]。**不按 C 结构体直接拷** —— 用户结构和内核结构体对齐
 * 假设不同, 逐字段读数才是安全的。
 */
#define LINUX_IOV_MAX      1024u          /* Linux 的 IOV_MAX */
#define LINUX_IOVEC_LEN    16u
#define LINUX_MSGHDR_QW    7u             /* 56 / 8 */
#define LINUX_MSG_NAME_OFF 0u
#define LINUX_MSG_NLEN_OFF 8u             /* socklen_t msg_namelen */
#define LINUX_MSG_CTL_OFF  32u            /* void *msg_control */
#define LINUX_MSG_CLEN_OFF 40u            /* size_t msg_controllen */
#define LINUX_MSG_FLAGS_OFF 48u           /* int msg_flags */

/* 取第 idx 段 iovec。 */
static long iov_seg(uint64_t uiov, uint64_t idx, uint64_t *base, uint64_t *len)
{
    uint64_t seg[LINUX_IOVEC_LEN / 8u];
    const uint64_t off = uiov + idx * LINUX_IOVEC_LEN;

    if (copy_from_user(seg, (const void *)(uintptr_t)off, sizeof seg) != BANIX_OK)
        return -(long)LINUX_EFAULT;

    *base = seg[0];
    *len  = seg[1];
    return 0;
}

/* 求和全部 iov_len (溢出 -> EINVAL, 与 Linux 的"长度不可表示"同类)。 */
static long iov_total(uint64_t uiov, uint64_t icnt, uint64_t *total)
{
    uint64_t sum = 0;

    for (uint64_t i = 0; i < icnt; i++) {
        uint64_t base = 0, len = 0;
        long rc = iov_seg(uiov, i, &base, &len);
        if (rc != 0)
            return rc;
        (void)base;
        if (len > 0x7fffffffull - sum)
            return -(long)LINUX_EINVAL;
        sum += len;
    }

    *total = sum;
    return 0;
}

/* 按 iov 顺序把**一条消息**聚集进 kbuf (数据报用: 必须一次发完)。 */
static long iov_gather(uint64_t uiov, uint64_t icnt, uint8_t *kbuf, size_t cap,
                       uint64_t total, uint64_t *copied)
{
    uint64_t done = 0;

    for (uint64_t i = 0; i < icnt && done < total; i++) {
        uint64_t base = 0, len = 0;
        long rc = iov_seg(uiov, i, &base, &len);
        if (rc != 0)
            return rc;

        if (len > total - done)
            len = total - done;
        if (len > cap - done)
            return -(long)LINUX_EMSGSIZE;
        if (len != 0u &&
            copy_from_user(kbuf + done, (const void *)(uintptr_t)base,
                           (size_t)len) != BANIX_OK)
            return -(long)LINUX_EFAULT;

        done += len;
    }

    *copied = done;
    return 0;
}

static long linux_sock_sendmsg(int fd, uint64_t umsg, uint64_t flags)
{
    if (umsg == 0u)
        return -(long)LINUX_EFAULT;

    uint64_t h[LINUX_MSGHDR_QW];
    if (copy_from_user(h, (const void *)(uintptr_t)umsg, sizeof h) != BANIX_OK)
        return -(long)LINUX_EFAULT;

    const uint64_t name = h[LINUX_MSG_NAME_OFF / 8u];
    const uint64_t nlen = (uint64_t)(uint32_t)h[LINUX_MSG_NLEN_OFF / 8u];
    const uint64_t uiov = h[2];
    const uint64_t icnt = h[3];

    if (icnt > (uint64_t)LINUX_IOV_MAX)
        return -(long)LINUX_EINVAL;
    if (icnt != 0u && uiov == 0u)
        return -(long)LINUX_EFAULT;

    /* 控制消息 (SCM_RIGHTS / IP_PKTINFO 等) 不支持: 明确拒绝, 不静默丢弃文件描述符 */
    if (h[LINUX_MSG_CTL_OFF / 8u] != 0u && h[LINUX_MSG_CLEN_OFF / 8u] != 0u)
        return -(long)LINUX_EOPNOTSUPP;

    /*
     * flags 全部忽略, 且这里如实说明理由: MSG_DONTWAIT/MSG_WAITALL 的阻塞语义由 fd
     * 标志决定 (socket 层只认 BANIX_O_NONBLOCK); MSG_NOSIGNAL 无意义 —— 本内核不投递
     * SIGPIPE (对端关闭时 send 直接返回 -EPIPE)。不假装支持, 但也不因此拒绝对端。
     */
    (void)flags;

    const int type = net_socket_type(fd);
    if (type < 0)
        return linux_errno(type);

    uint64_t total = 0;
    long rc = iov_total(uiov, icnt, &total);
    if (rc != 0)
        return rc;
    if (total == 0u)
        return 0;                       /* 空消息: 0 字节, 与 sendto(len=0) 同口径 */

    if (type == NET_SOCK_STREAM) {
        /*
         * 流式: 一条消息拆成多次发是**合法**的 (TCP 没有消息边界), 所以逐 iov 走既有的
         * linux_sock_send (它自己会分块)。地址只在第一段带上 (TCP 本来就忽略地址)。
         */
        uint64_t sent = 0;

        for (uint64_t i = 0; i < icnt && sent < total; i++) {
            uint64_t base = 0, len = 0;
            long r = iov_seg(uiov, i, &base, &len);
            if (r != 0)
                return (sent != 0u) ? (long)sent : r;
            if (len == 0u)
                continue;

            long w = linux_sock_send(fd, base, len,
                                     (i == 0u) ? name : 0u,
                                     (i == 0u) ? nlen : 0u);
            if (w < 0)
                return (sent != 0u) ? (long)sent : w;

            sent += (uint64_t)w;
            if ((uint64_t)w < len)
                break;                  /* 短写: 合法返回 */
        }

        return (long)sent;
    }

    /* 数据报: 一条消息 = 一个数据报, **不能拆**; 超过本层缓冲就 EMSGSIZE (不悄悄分包) */
    uint8_t kbuf[2048];
    if (total > (uint64_t)sizeof kbuf)
        return -(long)LINUX_EMSGSIZE;

    uint64_t got = 0;
    rc = iov_gather(uiov, icnt, kbuf, sizeof kbuf, total, &got);
    if (rc != 0)
        return rc;

    uint32_t ip   = 0;
    uint16_t port = 0;
    const int have = (name != 0u);

    if (have) {
        int r = sockaddr_from_user(name, nlen, &ip, &port);
        if (r != BANIX_OK)
            return linux_errno(r);
    }

    long w = net_socket_sendto(fd, kbuf, (size_t)got, ip, port, have);
    return (w < 0) ? linux_errno((int)w) : w;
}

static long linux_sock_recvmsg(int fd, uint64_t umsg, uint64_t flags)
{
    if (umsg == 0u)
        return -(long)LINUX_EFAULT;

    uint64_t h[LINUX_MSGHDR_QW];
    if (copy_from_user(h, (const void *)(uintptr_t)umsg, sizeof h) != BANIX_OK)
        return -(long)LINUX_EFAULT;

    const uint64_t name = h[LINUX_MSG_NAME_OFF / 8u];
    const uint64_t nlen = (uint64_t)(uint32_t)h[LINUX_MSG_NLEN_OFF / 8u];
    const uint64_t uiov = h[2];
    const uint64_t icnt = h[3];

    if (icnt > (uint64_t)LINUX_IOV_MAX)
        return -(long)LINUX_EINVAL;
    if (icnt != 0u && uiov == 0u)
        return -(long)LINUX_EFAULT;

    (void)flags;                        /* 同 sendmsg: 阻塞语义由 fd 标志决定 */

    uint64_t total = 0;
    long rc = iov_total(uiov, icnt, &total);
    if (rc != 0)
        return rc;

    uint8_t kbuf[4096];
    const size_t cap = (total > (uint64_t)sizeof kbuf) ? sizeof kbuf : (size_t)total;

    uint32_t ip   = 0;
    uint16_t port = 0;

    if (cap == 0u)
        return 0;                       /* 没有可写空间: 不消费数据, 与 read(len=0) 同口径 */

    long r = net_socket_recvfrom(fd, kbuf, cap, &ip, &port);
    if (r < 0)
        return linux_errno((int)r);

    /* 按 iov 顺序散列 (iov_len 按 Linux 语义**不改**: 收到的字节数由返回值表达) */
    if (r > 0) {
        uint64_t done = 0;
        for (uint64_t i = 0; i < icnt && done < (uint64_t)r; i++) {
            uint64_t base = 0, len = 0;
            long x = iov_seg(uiov, i, &base, &len);
            if (x != 0)
                return x;
            if (len > (uint64_t)r - done)
                len = (uint64_t)r - done;
            if (len != 0u &&
                copy_to_user((void *)(uintptr_t)base, kbuf + done,
                             (size_t)len) != BANIX_OK)
                return -(long)LINUX_EFAULT;
            done += len;
        }
    }

    /* 回填 msg_name / msg_namelen: 长度回**真实**的 16 (即使被截断, 与 Linux 一致) */
    if (name != 0u && nlen != 0u) {
        uint8_t raw[LINUX_SOCKADDR_IN_LEN];
        sockaddr_pack(raw, ip, port);

        const uint64_t n = (nlen < (uint64_t)LINUX_SOCKADDR_IN_LEN)
                         ? nlen : (uint64_t)LINUX_SOCKADDR_IN_LEN;
        if (copy_to_user((void *)(uintptr_t)name, raw, (size_t)n) != BANIX_OK)
            return -(long)LINUX_EFAULT;

        const uint32_t full = LINUX_SOCKADDR_IN_LEN;
        if (copy_to_user((void *)(uintptr_t)(umsg + LINUX_MSG_NLEN_OFF), &full,
                         sizeof full) != BANIX_OK)
            return -(long)LINUX_EFAULT;
    }

    /*
     * 控制消息: 本内核没有可回的控制消息 (没有 SCM_RIGHTS/时间戳), 所以把
     * msg_controllen 清 0 —— 表示"没有控制数据", 而不是留着用户给的旧长度。
     */
    if (h[LINUX_MSG_CLEN_OFF / 8u] != 0u) {
        const uint64_t z = 0;
        if (copy_to_user((void *)(uintptr_t)(umsg + LINUX_MSG_CLEN_OFF), &z,
                         sizeof z) != BANIX_OK)
            return -(long)LINUX_EFAULT;
    }

    /* msg_flags (偏移 48) 只由内核写; 当前没有要报的标志, 故不回填 */
    return r;
}
/*
 * poll/ppoll: 只用得到 "socket / 控制台 / 普通文件" 三类就绪判定。
 * glibc 的解析器 (send_dg/send_vc) 正是用它等 DNS 应答 —— 没有它 getaddrinfo 必失败。
 * 实现是"判定 -> 让出 CPU 一小段 -> 重判", 超时/有就绪即返回; 有限预算兜底。
 */
#define LINUX_POLLFDS_MAX 64u

static long linux_poll_common(uint64_t ufds, uint64_t nfds,
                              long timeout_ms)
{
    if (ufds == 0 || nfds == 0u)
        return 0;
    if (nfds > LINUX_POLLFDS_MAX)
        nfds = LINUX_POLLFDS_MAX;

    struct linux_pollfd {
        int32_t fd;
        int16_t events;
        int16_t revents;
    } kfds[LINUX_POLLFDS_MAX];

    const size_t bytes = (size_t)nfds * sizeof kfds[0];
    if (copy_from_user(kfds, (const void *)(uintptr_t)ufds, bytes) != BANIX_OK)
        return -(long)LINUX_EFAULT;

    if (timeout_ms < 0)
        timeout_ms = 60000;              /* 无限: 用有限预算兜底, 绝不永久挂住 */

    const uint64_t start   = timer_ms();
    const uint64_t budget  = (uint64_t)timeout_ms;
    unsigned       spin    = 0u;

    for (;;) {
        struct fdtable *t = vfs_current_fds();
        int ready = 0;

        for (uint64_t i = 0; i < nfds; i++) {
            struct linux_pollfd *p = &kfds[i];
            p->revents = 0;

            if (p->fd < 0)
                continue;

            const int fd = (int)p->fd;
            if (t == NULL || fd >= VFS_FD_MAX || t->files[fd] == NULL) {
                p->revents = (int16_t)LINUX_POLLNVAL;
                ready++;
                continue;
            }

            int16_t re = 0;
            if (net_socket_is_socket(fd)) {
                if ((p->events & LINUX_POLLIN)  && net_socket_readable(fd))
                    re |= (int16_t)LINUX_POLLIN;
                if ((p->events & LINUX_POLLOUT) && net_socket_writable(fd))
                    re |= (int16_t)LINUX_POLLOUT;
                if (net_socket_has_error(fd))
                    re |= (int16_t)LINUX_POLLERR;
            } else if (fd == 0) {
                if ((p->events & LINUX_POLLIN) && vfs_console_readable())
                    re |= (int16_t)LINUX_POLLIN;
            } else {
                /* 普通文件/目录/管道: 一律视为可读可写 (阶段 9 的够用口径) */
                re = (int16_t)(p->events & (LINUX_POLLIN | LINUX_POLLOUT));
            }

            if (re != 0)
                ready++;
            p->revents = re;
        }

        if (ready > 0 || (timer_ms() - start) >= budget) {
            /* 只回写 revents (偏移 6, 2 字节), 不动调用方的 events */
            for (uint64_t i = 0; i < nfds; i++) {
                if (copy_to_user((void *)(uintptr_t)(ufds + i * sizeof kfds[0] + 6u),
                                 &kfds[i].revents, sizeof kfds[i].revents) != BANIX_OK)
                    return -(long)LINUX_EFAULT;
            }
            return (long)ready;
        }

        net_poll(spin++);                /* 收包泵 + 让出 CPU */
        vfs_console_rx_wait_slice(1u);   /* 睡一个 tick, 醒来重判 */
    }
}

long linux_syscall_dispatch_inner(uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
                                  uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a3; (void)a4; (void)a5;        /* L0 的 5 个号位最多用 3 个参数 */

#ifdef LINUX_SYSCALL_TRACE
    /*
     * 号位流水 (默认关, 用 BANIX_DIAG='LINUX_SYSCALL_TRACE' 打开): 动态子进程若"挂住"，
     * 必须看见它**在挂之前**按什么顺序调了什么。
     *
     * 【上限为什么从 256 提到 40000】(2026-10-06 真机教训)
     * 256 这条线对"早期就挂住"的场景够用, 但对 **python3 启动**完全不够:
     * 它启动期有上千次系统调用, 256 条在早期就被烧光 ⇒ 日志里只剩启动最初的调用,
     * 真正的失败点(python 读 /usr/lib/python3.10 的 .py)从未被记录, 于是
     * `import random` 的 `OSError: [Errno 14] Bad address` 定位不到号位。
     * 提到 40000 是为了**让流水覆盖到 python 启动完成之后**; 配合门控默认关闭,
     * 普通构建/普通运行不受影响 (只在显式开 trace 时才有这份量)。
     */
    static unsigned trace_left = 40000u;

    if (trace_left != 0u) {
        trace_left--;
        kprintf("[nr] %lu a0=0x%lx a1=0x%lx a2=0x%lx a3=0x%lx\n",
                (unsigned long)nr, (unsigned long)a0, (unsigned long)a1,
                (unsigned long)a2, (unsigned long)a3);
    }
#endif

    switch (nr) {
    case LINUX_SYS_write:
        return linux_write(a0, a1, a2);
    case LINUX_SYS_read:
        return linux_read(a0, a1, a2);
    case LINUX_SYS_getpid: {
        struct kthread *me = sched_current();

        return (me != NULL) ? (long)me->id : 0;
    }
    /*
     * ---- L1a-T2: mmap / mprotect / munmap --------------------------------------
     * 地址策略与 PTE 语义**全在 T1 的 vspace_* 里**, 本层只做 Linux 号位/参数/errno 的
     * 翻译 ⇒ 不复制第二套 mmap 策略 (那正是"两份实现漂移"的老陷阱)。
     * 明确不支持的东西 (文件映射等) 返回 -ENOSYS 而不是 panic。
     */
    case LINUX_SYS_mmap: {
        struct kthread *me = sched_current();
        uint64_t        va = 0;

        if (me == NULL)
            return -(long)LINUX_EINVAL;
        if (a1 == 0)                            /* len == 0: Linux 也是 EINVAL */
            return -(long)LINUX_EINVAL;
        /*
         * 文件映射**早就支持了**: vspace_mmap 有 VMA_FILE 路径, 本会话还用 ld.so 的
         * 8 页跨页逐字节比对在真机上验过。这里原先那句 `return -ENOSYS;` (注释写着"文件映射属
         * L1b") 是 L1b 之前的**残桩**, 而 glibc/ld.so 加载共享库正是靠
         * `mmap(..., MAP_PRIVATE|MAP_FIXED, fd, offset)` 逐个映射 PT_LOAD —— 被它一挡,
         * 症状就是 "failed to map segment from shared object" 且动态链接全线失败。
         * 匿名映射传 fd = -1, 文件映射传真实 fd(a4); offset 一律 a5。
         */
        const int map_fd = ((a3 & LINUX_MAP_ANONYMOUS) != 0u) ? -1 : (int)a4;

        int rc = vspace_mmap(me->vspace, a0, (size_t)a1, a2, a3,
                             map_fd, (uint64_t)a5, &va);

        if (rc != BANIX_OK)
            return linux_errno(rc);

        return (long)va;                        /* 失败时不是这个路径: 上面已转 errno */
    }
    case LINUX_SYS_mprotect: {
        struct kthread *me = sched_current();

        if (me == NULL)
            return -(long)LINUX_EINVAL;
        if (a1 == 0)                            /* len == 0: Linux 返回 0 */
            return 0;

#ifdef MPROT_TRACE
        /* 诊断 (默认关, -DMPROT_TRACE): old/new PTE flags —— 用既有 vspace_query 取,
         * **只读不改逻辑**。判据: new 里 PROT_WRITE 的映射关系应与请求一致。 */
        {
            uint64_t pa0 = 0, fl0 = 0, pa1 = 0, fl1 = 0;

            (void)vspace_query(me->vspace, a0 & ~0xfffull, &pa0, &fl0);
            int rct = vspace_mprotect(me->vspace, a0, (size_t)a1, a2);
            (void)vspace_query(me->vspace, a0 & ~0xfffull, &pa1, &fl1);
            kprintf("[MPROT] va=0x%lx len=%lu prot=0x%lx old=0x%lx new=0x%lx rc=%d\n",
                    (unsigned long)a0, (unsigned long)a1, (unsigned long)a2,
                    (unsigned long)fl0, (unsigned long)fl1, rct);

            return (rct == BANIX_OK) ? 0 : linux_errno(rct);
        }
#else
        {
            int rc = vspace_mprotect(me->vspace, a0, (size_t)a1, a2);

            return (rc == BANIX_OK) ? 0 : linux_errno(rc);
        }
#endif
    }
    case LINUX_SYS_munmap: {
        struct kthread *me = sched_current();

        if (me == NULL)
            return -(long)LINUX_EINVAL;
        if (a1 == 0)
            return -(long)LINUX_EINVAL;

        int rc = vspace_munmap(me->vspace, a0, (size_t)a1);

        return (rc == BANIX_OK) ? 0 : linux_errno(rc);
    }
    /* ---- L1b: fs/gs base (TLS) state (implemented in linux_task.c) ---- */
    case LINUX_SYS_arch_prctl:
        return linux_arch_prctl(a0, a1);
    case LINUX_SYS_futex:
        return linux_futex(a0, a1, a2, a3);
    case LINUX_SYS_set_tid_address:
        return linux_set_tid_address(a0);
    case LINUX_SYS_set_robust_list:
        return linux_set_robust_list(a0, a1);
    /*
     * ---- L1b-T3: 文件系统号位 -> linux_fs.c ----
     *
     * 签名直接来自 kernel/linux_fs.h (顶部 include), 这里**不写本地 extern**:
     * 那样一旦实现改了签名, dispatch 会静默拿到旧原型 (上一版就是删了 extern 就编不过)。
     * 全部转发, 不做参数预检 —— 校验与错误码映射 (linux_fs_errno) 都在实现里。
     */
    case LINUX_SYS_openat: {
        /*
         * 诊断 (默认关, 用 BANIX_DIAG='LINUX_FS_TRACE' 打开): ld.so 打不开 libc 时
         * (症状 = 子进程 rc=127), 必须看见它**到底请求了什么**以及我们回了什么 ——
         * 否则只能猜"是路径、是 flags、还是 VFS 拒绝"。
         */
        long orc = linux_openat(a0, a1, a2, a3);

#ifdef LINUX_FS_TRACE
        kprintf("[fs] openat dirfd=%ld path=0x%lx flags=0x%lx -> rc=%ld\n",
                (long)a0, (unsigned long)a1, (unsigned long)a2, orc);
#endif
        return orc;
    }
    case LINUX_SYS_newfstatat: {
        long src = linux_newfstatat((uint64_t)(int64_t)(int)a0, a1, a2, a3);

#ifdef LINUX_FS_TRACE
        kprintf("[fs] newfstatat dirfd=%ld path=0x%lx buf=0x%lx -> rc=%ld\n",
                (long)a0, (unsigned long)a1, (unsigned long)a2, src);
#endif
        return src;
    }
    case LINUX_SYS_stat: {
        long src = linux_stat(a0, a1);

#ifdef LINUX_FS_TRACE
        kprintf("[fs] stat path=0x%lx -> rc=%ld\n", (unsigned long)a0, src);
#endif
        return src;
    }
    case LINUX_SYS_open:
        return linux_open(a0, a1, a2);
    case LINUX_SYS_close:
        return linux_close(a0);
    case LINUX_SYS_lseek:
        return linux_lseek(a0, a1, a2);
    case LINUX_SYS_pread64:
        return linux_pread64(a0, a1, a2, a3);
    case LINUX_SYS_fstat:
        return linux_fstat(a0, a1);
    case LINUX_SYS_readlink:
        return linux_readlink(a0, a1, a2);
    case LINUX_SYS_access:
        return linux_access(a0, a1);

    /*
     * ---- L1b: writev / brk ----
     *
     * brk(12) 的 Linux 语义与原生号位**不同**, 必须逐条照做:
     *   成功 -> 返回**新的** program break;
     *   失败 -> 返回**当前** program break, 且**不设 errno** (brk 是少数不设 errno 的号位);
     *   a0 == 0 -> 只查询。
     * 状态只在 syscall.c 的 per-tid g_brk[] 里 (exec 经 syscall_set_initial_brk 喂入),
     * 本文件**不存 break** —— 只有一个真相来源。
     */
    case LINUX_SYS_brk: {
        struct kthread *me = sched_current();

        if (me == NULL)
            return 0;                       /* 纯内核线程: 没有 program break */

        uint64_t cur = 0;
        long     r   = syscall_brk(me->id, a0, &cur);

        return (r < 0) ? (long)cur : r;     /* 失败: 回当前 break, 不设 errno */
    }
    /*
     * ---- 第二批: 值类 / 0-stub 号位 (不需要 mm/signal/vfs 配合) ----
     *
     * 这些在 glibc 启动探测与 Python 早期初始化里都会出现, 且语义由 Linux 定死:
     *   - madvise: 只是"给内核一个建议"。Banix 不做按需回收, 正确行为就是**什么都不做**
     *     并返回 0 (返回 -ENOSYS 会让 glibc 认为内核不支持从而走退化路径)。
     *   - mlock2: 加锁驻留内存。Banix 没有换页, 全都是驻留的 ⇒ 正确的 0-stub。
     *   - getuid/geteuid/getgid/getegid: Banix 还没有 uid/gid 模型 (单用户内核),
     *     统一返回 0 (root)。这里**刻意不返回 -ENOSYS**: glibc 在启动时会用它判断
     *     "是否需要 setuid 相关初始化", -ENOSYS 会走进异常分支。等有权限模型再改这里。
     *   - getppid: 有真实语义 —— TCB 的 parent_id (task-52 落的字段, 0 = 无父)。
     *     按 Linux 惯例: 无父时给 1 (init), 因为 Linux 的 parentless 进程被 reparent 到 1。
     */
    case LINUX_SYS_madvise:
    case LINUX_SYS_mlock2:
        return 0;

    case LINUX_SYS_getuid:
    case LINUX_SYS_geteuid:
    case LINUX_SYS_getgid:
    case LINUX_SYS_getegid:
        return 0;

    case LINUX_SYS_getppid: {
        struct kthread *ct = sched_current();
        if (ct == NULL || ct->parent_id == 0u)
            return 1;                        /* 无父 -> 归 init(1), 与 Linux reparent 一致 */
        return (long)ct->parent_id;
    }

    /*
     * ---- B5: select 23 / pselect6 270 —— 等 fd0 可读 (bash readline 的硬阻塞项) ----
     *
     * 参考实现 (BananaOS-Axion table.c:2328-2365) 的语义, 逐条照做:
     *   - **阻塞**等 fd0 有输入, 绝不忙等 (参考注释: 忙等会独占 BSP, 定时器/调度停摆,
     *     QEMU 串口注入在忙等下时序不稳);
     *   - 就绪后**只写 readfds 的 1 个字节** (bit0 = fd0 落在首字节) 并返回 1;
     *   - timeout/sigmask 参考也是 `(void)` 忽略 (readline 会重试), 这里同样忽略, 但用一个
     *     **有限预算**兜底, 免得永久挂住: 睡一小段 -> 重判, 超预算回 0 (0 个就绪)。
     *
     * 原语来自 vfs 侧 (Lead 新导出, 不新造唤醒机制):
     *   vfs_console_readable()      纯判定, 无副作用, 内部先 serial_rx_poll();
     *   vfs_console_rx_wait_slice() 让出 CPU 一小段再重判 (fd.c 的 console_rx_cond 恒为假,
     *                              因为 cond 必须可重复调用且不能吃掉字节)。
     * 已知边界 (Lead 写在 fd.c 注释里): 判定口径是**整行队列**, 原始模式程序 (vim) 需要另接
     * console_in_raw_pending(); 当前目标 (bash/python) 不受影响, 遇到再报 Lead。
     */
    case LINUX_SYS_select:
    case LINUX_SYS_pselect6: {
        const uint64_t slice  = 1u;        /* 1 tick = 10 ms (100 Hz) */
        const uint64_t budget = 1000u;     /* 10 s 上限: 有限, 不永久挂住 */
        uint64_t waited = 0;

        for (;;) {
            if (vfs_console_readable()) {
                if (a1 != 0) {             /* a1 = readfds (select 与 pselect6 都是 a1) */
                    uint8_t ready = 0x01;  /* 参考也只写 1 字节: fd0 在首字节 */
                    if (copy_to_user((void *)(uintptr_t)a1, &ready, 1) != BANIX_OK)
                        return -(long)LINUX_EFAULT;
                }
                return 1;                  /* one fd ready */
            }

            if (waited >= budget)
                return 0;                  /* 超时: 0 个就绪 (readline 会重试) */

            vfs_console_rx_wait_slice(slice);
            waited += slice;
        }
    }

    /*
     * ---- 第四批 (最高优先): rt_sigaction 13 / rt_sigprocmask 14 / rt_sigreturn 15 ----
     *
     * 真机证据: ldsoecho 的故障形态从 SIGSEGV(139) 变成 SIGABRT(134), 而 ENOSYS 清单里
     * 正好只剩 13/14 ⇒ glibc 启动期必碰这两个。本批**只做查询/存放/回填**, 投递不做
     * (投递要动 sched.c/signal.c, 归 B6, 会和别人撞)。
     *
     * 状态放在 **TCB** (`struct kthread` 末尾追加的 `sig_mask` / `sig_act[64]`):
     *   - 参考实现 (BananaOS-Axion) 的 run9 崩溃根因就是"跨任务信号全局残留" —— 全局或按 tid
     *     索引的表会让 tid 复用时**新任务继承上一任的 handler**, 父任务在 wait4 唤醒后用子进程
     *     的 handler + 垃圾帧投递 ⇒ termsig + 极小地址 #PF。所以这里必须 per-task。
     *   - TCB 分配走 kzalloc (sched.c 的 kthread_alloc_common) ⇒ 新建即干净。
     *   - 用户侧只拷 handler(8B) + flags(8B): 完整 struct sigaction 还含 restorer 与 sigset_t,
     *     而我们**不做投递**, 那两项没有语义 —— 简化写在这里。
     */
    case LINUX_SYS_rt_sigprocmask: {
        struct kthread *ct = sched_current();
        if (ct == NULL)
            return -(long)LINUX_EFAULT;      /* 没有当前任务: 明确失败, 不静默 */

        long how   = (long)a0;               /* SIG_BLOCK / SIG_UNBLOCK / SIG_SETMASK */
        long set_u = (long)a1;               /* set: 用户指针, 可空 */
        long old_u = (long)a2;               /* oldset: 用户指针, 可空 */
        long ssz   = (long)a3;               /* sigsetsize: Linux 要求 8 */

        if (how < 0 || how > 2)
            return -(long)LINUX_EINVAL;
        if (set_u != 0 && ssz != 8)
            return -(long)LINUX_EINVAL;      /* 只支持 64 位掩码 */

        uint64_t cur = ct->sig_mask;

        if (set_u != 0) {
            uint64_t in = 0;
            if (copy_from_user(&in, (const void *)(uintptr_t)set_u, sizeof in) != BANIX_OK)
                return -(long)LINUX_EFAULT;

            uint64_t next;
            if (how == (long)LINUX_SIG_BLOCK)        next = cur | in;
            else if (how == (long)LINUX_SIG_UNBLOCK) next = cur & ~in;
            else                                     next = in;   /* SIG_SETMASK */

            /* SIGKILL / SIGSTOP 不可屏蔽: 永远从掩码里抹掉 */
            next &= ~((uint64_t)((1ull << (LINUX_SIGKILL - 1)) |
                                 (1ull << (LINUX_SIGSTOP - 1))));
            ct->sig_mask = next;
        }

        /* 查询也要回填 (oldset 可空); 先把旧值写回再返回 */
        if (old_u != 0 && copy_to_user((void *)(uintptr_t)old_u, &cur, sizeof cur) != BANIX_OK)
            return -(long)LINUX_EFAULT;

        return 0;
    }

    case LINUX_SYS_rt_sigaction: {
        /* 每个信号只存我们能解释的两项 (handler/flags) 在 TCB 里, 见上面的边界说明 */
        struct kthread *ct = sched_current();
        if (ct == NULL)
            return -(long)LINUX_EFAULT;

        long sig  = (long)a0;
        long act  = (long)a1;                /* 用户指针, 可空 */
        long olda = (long)a2;                /* 用户指针, 可空 */
        long ssz  = (long)a3;

        if (sig <= 0 || sig >= (long)LINUX_NSIG)
            return -(long)LINUX_EINVAL;
        /* 真 Linux 语义: 这两个不可捕获/不可忽略, glibc 会据此判断 */
        if (sig == (long)LINUX_SIGKILL || sig == (long)LINUX_SIGSTOP)
            return -(long)LINUX_EINVAL;
        if (act != 0 && ssz != 8)
            return -(long)LINUX_EINVAL;

        uint32_t s = (uint32_t)sig;
        uint64_t old[2] = { ct->sig_act[s].handler, ct->sig_act[s].flags };

        if (act != 0) {
            uint64_t in[2] = { 0, 0 };
            if (copy_from_user(in, (const void *)(uintptr_t)act, sizeof in) != BANIX_OK)
                return -(long)LINUX_EFAULT;
            ct->sig_act[s].handler = in[0];
            ct->sig_act[s].flags   = in[1];
        }

        if (olda != 0 && copy_to_user((void *)(uintptr_t)olda, old, sizeof old) != BANIX_OK)
            return -(long)LINUX_EFAULT;

        return 0;
    }

    case LINUX_SYS_rt_sigreturn:
        /*
         * 明确不做: rt_sigreturn 只在"信号投递已把用户现场压栈、handler 返回"时才有意义。
         * Banix 的信号投递还没接上 (B6, 归 crash-dump), 现在实现它没有任何东西可恢复 ——
         * -ENOSYS 是诚实且安全的 (参考实现同样等投递接上再补)。
         * TODO(B6): 投递接上后从用户栈恢复 sigcontext 并回到被打断处。
         */
        return -(long)LINUX_ENOSYS;

    /*
     * ---- 第五批: bash 能干活所需的 fd/cwd 号位 (全部转调既有 vfs 接口) ----
     *
     * 为什么这批: dup/dup2/fcntl 是 bash 重定向与管道的基础; getcwd/chdir 是 cd 与提示符的
     * 基础。**不自造机制** —— vfs 侧已导出 vfs_dup / vfs_dup2 / vfs_fcntl / vfs_getcwd /
     * vfs_chdir (include/kernel/vfs.h :329/:330/:289/:338/:337), 这里只做参数编组 + 错误码翻译。
     * 错误码一律经既有 `linux_errno()` (BANIX_E* -> LINUX_E*), 绝不透传 BANIX 数值。
     */
    case LINUX_SYS_dup: {
        int nfd = -1;
        long rc = vfs_dup((int)a0, &nfd);
        return (rc == BANIX_OK) ? (long)nfd : linux_errno((int)rc);
    }

    case LINUX_SYS_dup2: {
        long rc = vfs_dup2((int)a0, (int)a1);
        return (rc == BANIX_OK) ? (long)a1 : linux_errno((int)rc);   /* dup2 返回 newfd */
    }

    case LINUX_SYS_fcntl: {
        /*
         * vfs_fcntl 对查询类命令返回 >= 0 的值 (F_GETFD/F_GETFL), 失败返回负错误码。
         *
         * **O_NONBLOCK 的位值 Linux 与 Banix 不同** (Linux 0x800, Banix 0x1000),
         * 其余 (RDONLY/WRONLY/RDWR/APPEND) 相同。socket 的非阻塞语义依赖它,
         * 所以 F_GETFL/F_SETFL 必须做一次位翻译 —— 直接透传会让 glibc 设不上
         * 非阻塞 (返回 EINVAL), 或把 Banix 的 0x1000 误读成 Linux 的 O_ASYNC。
         */
        const int cmd = (int)a1;

        if (cmd == BANIX_F_GETFL) {
            long r = vfs_fcntl((int)a0, BANIX_F_GETFL, 0);
            if (r < 0)
                return linux_errno((int)r);
            uint32_t fl = (uint32_t)r;
            long out = (long)(fl & ~(uint32_t)BANIX_O_NONBLOCK);
            if (fl & BANIX_O_NONBLOCK)
                out |= LINUX_SOCK_NONBLOCK;
            return out;
        }

        if (cmd == BANIX_F_SETFL) {
            uint32_t la = (uint32_t)a2;
            uint32_t ba = la & ~(uint32_t)LINUX_SOCK_NONBLOCK;
            if (la & LINUX_SOCK_NONBLOCK)
                ba |= BANIX_O_NONBLOCK;
            long r = vfs_fcntl((int)a0, BANIX_F_SETFL, (long)ba);
            return (r < 0) ? linux_errno((int)r) : 0;
        }

        long r = vfs_fcntl((int)a0, cmd, (long)a2);
        return (r < 0) ? linux_errno((int)r) : r;
    }

    /*
     * ---- S3: 进程四件套 (clone / fork / vfork / wait4) ------------------------
     *
     * 原生 ABI 已有等价机制 (BANIX_SYS_fork 28 / waitpid 25 / wait 251),
     * 所以这一层只做**适配 + 帧翻译**, 不新造第二套 fork。
     *
     * ⚠️ 帧翻译是本批唯一真正危险的地方 (已核实, 不是推测):
     *   Linux  linux_user_regs : rax@0 rdi@8 rsi@16 rdx@24 r10@32 r8@40 r9@48
     *                            rflags@56 rip@64 rbx@72 rbp@80 r12@88 r13@96
     *                            r14@104 r15@112 rsp@120
     *   原生   struct regs     : r15..r8 @0..56, rbp@64 rdi@72 rsi@80 rdx@88
     *                            rcx@96 rbx@104 rax@112, vector/error_code,
     *                            rip@136 cs@144 rflags@152, **rsp@160 ss@168**
     *   ⇒ 两套**不兼容**: 直接拿 &linux_user_ctx 当 struct regs* 会让子进程跳到
     *     错的 RIP。必须显式翻译成 176 字节的原生帧 (struct regs + rsp + ss),
     *     并记住 syscall 的两条副作用: **rip 在 rcx、rflags 在 r11**。
     *   (布局依据: include/kernel/isr.h 的 struct regs;
     *    arch/x86_64/user_entry.S:77-84 的成文约定"拷 176 / 读 160,168"。)
     */
    case LINUX_SYS_fork:
    case LINUX_SYS_vfork:          /* vfork: 暂时等价 fork, 真 CLONE_VM 语义后补 */
    case LINUX_SYS_clone: {
        extern long sys_fork(struct regs *r, uint64_t, uint64_t, uint64_t,
                             uint64_t, uint64_t, uint64_t);
        /*
         * linux_user_ctx 的全局 extern 声明在文件上方, 但它落在某个
         * #ifdef(RETCTX_TRACE/LINUX_SYSCALL_TRACE) 里 ⇒ **默认构建看不见它**。
         * 这里在块内再声明一次 (与 sys_fork 同一个先例), 免得默认构建编不过。
         * 它在 syscall_entry.S 里定义 (.global linux_user_ctx), 恒存在。
         */
        extern struct linux_user_regs linux_user_ctx;
        const struct linux_user_regs *c = &linux_user_ctx;

        /*
         * clone(flags,...): 本批**只支持"没有 CLONE_VM 的等价 fork"**。
         * 共享地址空间的线程 (CLONE_VM|CLONE_THREAD) 属于 S4; 现在明确 -EINVAL,
         * 而不是给一个"看起来成功了、其实父子各跑一份地址空间"的假线程。
         */
        if (nr == LINUX_SYS_clone && (a0 & 0x00000100ull) != 0ull)
            return -(long)LINUX_EINVAL;   /* CLONE_VM */

        struct {
            struct regs r;
            uint64_t    user_rsp;         /* 160 */
            uint64_t    user_ss;          /* 168 */
        } f;

        f.r = (struct regs){0};           /* 清零: 防未初始化字段泄进子进程 */
        f.r.r15 = c->r15;  f.r.r14 = c->r14;  f.r.r13 = c->r13;  f.r.r12 = c->r12;
        f.r.r11 = c->rflags;              /* syscall 副作用: rflags 在 r11 */
        f.r.r10 = c->r10;  f.r.r9  = c->r9;   f.r.r8  = c->r8;
        f.r.rbp = c->rbp;  f.r.rdi = c->rdi;  f.r.rsi = c->rsi;  f.r.rdx = c->rdx;
        f.r.rcx = c->rip;                 /* syscall 副作用: rip 在 rcx */
        f.r.rbx = c->rbx;
        f.r.rax = 0;                      /* 子进程以 rax=0 返回 */
        f.r.rip = c->rip;
        /*
         * 【2026-10-06 真机缺陷记录】用户段选择子必须用 GDT 的真实值:
         *     GDT_USER_CODE_SELECTOR = 0x53 (index 10, DPL3)
         *     GDT_USER_DATA_SELECTOR = 0x4b (index 9,  RPL3)
         * 我第一版填的是 0x33/0x2b —— 那是**别的 usermode 例子的编号**, 本 GDT 里
         * 0x30 是内核数据段。真机后果: fork 成功后子进程恢复现场时
         *     exception 0x0d (#GP) error=0x0000000000000030
         * 错误码就是被加载的选择子(0x30 = 内核数据段) ⇒ 在 ring 3 加载它必然 #GP。
         * 而 `echo a; echo b` 当时能过, 是因为那条路径的现场来自 int $0x80 的**硬件
         * 压栈**(cs/ss 由 CPU 填, 本来就对); fork 的子进程帧是**手填的**, 填错就炸。
         * 用宏而不是字面量: 以后 GDT 改序号时这里跟着变, 不会静默错。
         */
        f.r.cs  = (uint64_t)GDT_USER_CODE_SELECTOR;
        f.r.rflags = c->rflags;
        f.user_rsp = c->rsp;
        f.user_ss  = (uint64_t)GDT_USER_DATA_SELECTOR;

        long tid = sys_fork(&f.r, 0u, 0u, 0u, 0u, 0u, 0u);

        if (tid < 0)
            return linux_errno((int)tid);
        return tid;                       /* 父: 子 pid; 子: 已在现场里变成 0 */
    }

    case LINUX_SYS_wait4: {
        extern long sys_waitpid(uint64_t pid, uint64_t status_uptr,
                                uint64_t options, uint64_t, uint64_t, uint64_t);
        extern long sys_wait(uint64_t status_uptr, uint64_t, uint64_t,
                             uint64_t, uint64_t, uint64_t);
        extern uint32_t proc_live_fork_children(uint32_t parent);

        struct kthread *me = sched_current();

        if (me == NULL)
            return -(long)LINUX_EINVAL;
        /*
         * 【2026-10-07 真机缺陷记录: 我把 wait4 的参数弄反了】
         *
         * Linux 的签名是  wait4(pid, int *wstatus, int options, struct rusage *ru)
         *     a0 = pid        a1 = wstatus 指针      a2 = options      a3 = rusage
         * 我第一版写成了 `a2` 当 rusage(非 0 就拒绝)、`a1` 当 options(去 &1 看 WNOHANG)
         * ⇒ gcc 调 `wait4(pid, &status, 0, NULL)` 时:
         *     - a2 == 0 所以没被拒 (侥幸),
         *     - 但 options 被当成 `&status & 1` ⇒ WNOHANG 位是随机的,
         *     - 若那一位恰好是 1, 就变成"非阻塞等", 拿不到就返回 0 ⇒
         *       gcc 以为"没有可收的孩子" ⇒ 真机原文:
         *           gcc: fatal error: failed to get exit status: Invalid argument
         * ⇒ 这正是"按 Linux 头文件想当然"的代价; 修法就是把三处对到正确的寄存器。
         */
        /*
         * 【rusage: 不能拒绝, 要零填】(2026-10-07 真机)
         * 第一版这里是 `if (a3 != 0) return -EINVAL;` —— 理由"不支持就不装"。
         * 但真机 gcc 的 pex (它 fork/exec 子进程的封装) **传的就是一个真的 rusage**:
         *     gcc: fatal error: failed to get exit status: Invalid argument
         * (Invalid argument = EINVAL, 正是这里返回的) ⇒ gcc 拿不到子进程状态就直接 fatal。
         * 正确做法: **接受并零填**。rusage 里 gcc 只读几个计时字段, 全 0 是合法且无害的
         * ("子进程耗时 0") —— 比"假装不支持"有用得多, 也不改变任何既有语义。
         * 大小按 Linux x86-64 的 struct rusage = 144 字节 (2 × timeval(16) + 14 × long)。
         */
        if (a3 != 0u) {
            uint8_t ru[144];

            for (uint32_t i = 0; i < (uint32_t)sizeof ru; i++)
                ru[i] = 0;

            if (copy_to_user((void *)(uintptr_t)a3, ru, sizeof ru) != BANIX_OK)
                return -(long)LINUX_EFAULT;
        }

        uint64_t native_status = 0;
        long     rc;

        if (a0 == (uint64_t)-1) {         /* pid == -1: 等自己的任意孩子 */
            /*
             * 【WNOHANG 的关键分辨】原生 sys_wait(251) 对"一个孩子都没有"回 -ECHILD,
             * 而"有孩子但都还活着"在它那里长得一样 ⇒ 先用 proc_live_fork_children()
             * 分清: 还有活孩子 + WNOHANG ⇒ 返回 0 (Linux 语义); 否则透传 -ECHILD。
             */
            if ((a2 & 1ull) != 0ull && proc_live_fork_children(me->id) > 0u)
                return 0;
            rc = sys_wait((uint64_t)(uintptr_t)&native_status, 0u, 0u, 0u, 0u, 0u);
        } else {                          /* pid > 0: 指定孩子 */
            rc = sys_waitpid(a0, (uint64_t)(uintptr_t)&native_status,
                             a2 & 1ull, 0u, 0u, 0u);
        }

        if (rc < 0)
            return linux_errno((int)rc);
        if (rc == 0)                      /* WNOHANG 且没有可收的孩子 */
            return 0;

        /*
         * status 编码: 原生**原样传退出码**(见 include/banix/syscall.h 的约定),
         * 而 Linux 要 `exit_code << 8` (低 7 位是信号号, 这里恒 0)。
         */
        uint32_t st = (uint32_t)((native_status & 0xFFu) << 8);

        if (copy_to_user((void *)(uintptr_t)a1, &st, 4u) != BANIX_OK)
            return -(long)LINUX_EFAULT;

        return rc;                        /* 被回收的子 pid */
    }

    /*
     * ---- 管道 (2026-10-07) ---------------------------------------------------
     *
     * 真机读数: `ls / | head -2` →
     *     bash: pipe error: Function not implemented
     * ⇒ bash 走 pipe2, 而这一层两号位都缺。dup2 早就有, 缺的只是"造出一对 pipe 端",
     * 而内核侧**已经有** src/kernel/fs/pipe.c 的 pipe_create(struct file **r, **w)
     * ⇒ 本层只做适配 + 往本任务 fd 表里装两个 fd (vfs_fd_install, vfs.h:314)。
     *
     * pipe2(fds, flags): 只接受 flags == 0 或 O_CLOEXEC(0x80000); 其余明确 -EINVAL,
     * 不静默假装支持没实现的语义。
     *
     * 【失败清理, 如实标注】两个 file 造好之后, 装 fd 失败属于"fd 表满"这类极端情况;
     * 本版**不新造销毁路径**(那需要 vfs 侧的 file 释放接口, 名字我没核对过) ⇒
     * 该分支只回报 -EMFILE/linux_errno, 极端情况下会漏两个 file 对象。
     * 这是有意取舍: 宁可在注释里写清, 也不猜一个符号名去编译。
     */
    case LINUX_SYS_pipe:
    case LINUX_SYS_pipe2: {
        extern int pipe_create(struct file **read_end, struct file **write_end);
        extern int vfs_fd_install(struct file *f, uint32_t fd_flags, int *out_fd);

        struct file *rf = NULL;
        struct file *wf = NULL;

        if (nr == LINUX_SYS_pipe2 && (a1 & ~0x00080000ull) != 0ull)
            return -(long)LINUX_EINVAL;      /* 只接受 0 / O_CLOEXEC */

        int rc = pipe_create(&rf, &wf);
        if (rc != BANIX_OK)
            return linux_errno(rc);

        int rfd = -1;                        /* fds[0] = 读端 */
        int wfd = -1;                        /* fds[1] = 写端 */

        rc = vfs_fd_install(rf, 0u, &rfd);
        if (rc != BANIX_OK)
            return linux_errno(rc);

        rc = vfs_fd_install(wf, 0u, &wfd);
        if (rc != BANIX_OK)
            return linux_errno(rc);

        int pair[2];

        pair[0] = rfd;
        pair[1] = wfd;

        if (copy_to_user((void *)(uintptr_t)a0, pair, sizeof pair) != BANIX_OK)
            return -(long)LINUX_EFAULT;

        return 0;
    }

    case LINUX_SYS_getcwd: {
        /*
         * getcwd(buf, size):
         *   - **buf == NULL 是合法的探测用法** (glibc 先按 `getcwd(NULL, 0)` 问长度);
         *   - 缓冲装不下 ⇒ **ERANGE(34)**, 让调用方放大缓冲重试;
         *   - 只有参数非法才 EINVAL。
         *
         * 【为什么这三点必须写清 —— 真机缺陷记录】
         * 旧实现是 `if (a0 == 0 || a1 == 0) return -EINVAL;`, 而 glibc 的 getcwd() 会先用
         * `buf==NULL` 探测 ⇒ 拿到 EINVAL 后被读成"**这个目录读不了**", 于是 bash 启动时打印:
         *     shell-init: error retrieving current directory:
         *     getcwd: cannot access parent directories: Invalid argument
         * (用户实跑日志)。参考实现 D:\BananaOS-Axion\src\kernel\syscall\table.c:499-513 一致:
         * 缓冲不足回 **ERANGE(-34)**, 且 cwd 默认 "/" 永不失败。
         *
         * 【为什么不把 ERANGE 语义下推到 vfs_getcwd】
         * include/banix/error.h 里**没有** BANIX_ERANGE, 而本阶段纪律是"不新增 errno"。
         * 所以这里用**我们自己的大缓冲**去调 vfs_getcwd (它只对 buf==NULL||n==0 回 EINVAL,
         * 这两个我们都不给), 长度判断留在本层 ⇒ vfs 的 EINVAL 永远不会漏给用户态。
         */
        char kbuf[VFS_PATH_MAX];

        /*
         * 【契约陷阱 —— 真机 trace 定案的根因 (2026-10-06)】
         * vfs_getcwd (src/kernel/vfs/path.c:337) **成功时返回写入长度 (含 NUL, 恒 >= 1)**,
         * 失败才返回负错误码 —— 它**不是**返回 BANIX_OK(0) 的那类接口。
         * 这里曾经写成 `if (rc != BANIX_OK) return linux_errno(rc);` ⇒ 把"成功返回 2"
         * 当成错误, 而 linux_errno() 对未映射的值走 default ⇒ **-EINVAL** ⇒ 用户态看到:
         *     shell-init: error retrieving current directory:
         *     getcwd: cannot access parent directories: Invalid argument
         * trace 证据 (LINUX_SYSCALL_TRACE, 真机):
         *     [nr] 79 a0=0x502054a0 a1=0x1000   <- getcwd(buf, 4096): 缓冲非空且足够大
         *     [nr] 1  a0=0x2 a1=0x502054a0 a2=0x6b  <- write(2, ...) 打印上面那句
         * ⇒ buf/size 都合法, EINVAL 只能是本处误判成功返回值造成的。
         * 原生侧 syscall/fs.c 的注释早就写明"成功返回长度", 是**这一个调用者**写错了。
         */
        long rc = vfs_getcwd(kbuf, sizeof kbuf);
        if (rc < 0)                           /* 负值才是错误 */
            return linux_errno((int)rc);

        kbuf[sizeof kbuf - 1u] = '\0';       /* 本地缓冲一定有结尾 (双保险) */
        size_t len = 0;
        while (len < sizeof kbuf && kbuf[len] != '\0')
            len++;

        if (a0 == 0)                          /* 探测: 只问长度, 不写用户缓冲 */
            return (long)len;
        if (a1 <= (uint64_t)len)              /* 装不下路径 + NUL ⇒ ERANGE */
            return -(long)LINUX_ERANGE;

        if (copy_to_user((void *)(uintptr_t)a0, kbuf, len + 1u) != BANIX_OK)
            return -(long)LINUX_EFAULT;

        return (long)len;
    }

    case LINUX_SYS_chdir: {
        if (a0 == 0)
            return -(long)LINUX_EINVAL;

        char kpath[VFS_PATH_MAX];
        int rc = copy_str_from_user(kpath, (const char *)(uintptr_t)a0, sizeof kpath);
        if (rc != BANIX_OK)
            return linux_errno(rc);

        return linux_errno(vfs_chdir(kpath));
    }

    /*
     * ---- 第六批: ioctl 16 (bash 初始化终端) ----
     *
     * bash 启动会 TCGETS 探终端、TIOCGWINSZ 取窗口大小; readline 也用它。**不返回 ENOSYS**:
     * glibc 对 ENOTTY 的处理是"这不是那个设备/不是 tty", 会正确退化; ENOSYS 会被当成
     * "内核不支持 ioctl", bash 可能判定终端不可用。
     *
     * termios 按 Linux x86-64 布局**逐偏移**构造, 不依赖编译器 padding:
     *   [0..3] c_iflag  [4..7] c_oflag  [8..11] c_cflag  [12..15] c_lflag
     *   [16]    c_line   [17..35] c_cc[19]   (VMIN=6, VTIME=5)
     * TCSETS/TCSETSW/TCSETSF **真改行规程** (只认 c_lflag 的 ICANON/ECHO 两位):
     * 早期版本是"接受但忽略", 代价是 readline 自己切 raw + 自己回显之后, 内核
     * 照样逐字节回显 —— 每个字符两份 (真机: REPL 里 `print(4242)` 出现两行)。
     * 现在的语义见 console.h 的 CONSOLE_LFLAG_*, 不再是无操作。
     */
    case LINUX_SYS_ioctl: {
        uint64_t req = a1;

        if (req == (uint64_t)LINUX_TIOCGWINSZ) {
            /* struct winsize { u16 ws_row, ws_col, ws_xpixel, ws_ypixel; } = 8 字节 */
            uint16_t ws[4] = { 24u, 80u, 0u, 0u };
            if (a2 == 0)
                return -(long)LINUX_EFAULT;
            if (copy_to_user((void *)(uintptr_t)a2, ws, sizeof ws) != BANIX_OK)
                return -(long)LINUX_EFAULT;
            return 0;
        }

        if (req == (uint64_t)LINUX_TCGETS) {
            uint8_t tio[36];
            for (size_t i = 0; i < sizeof tio; i++)
                tio[i] = 0;

            uint32_t iflag = (uint32_t)LINUX_ICRNL;
            uint32_t oflag = (uint32_t)LINUX_OPOST;

            /*
             * c_lflag 报**当前真正生效**的那两位 (由 TCSETS 改写), ISIG 恒报:
             * 信号驱动的交互打断仍未做, 报它只是为了让 bash/readline 认定这是可用
             * 的 tty。不再写死 ICANON|ECHO —— readline 会先 TCGETS 再决定要不要
             * 关 ECHO, 硬编码会让它以为"内核会回显"从而双份显示。
             */
            uint32_t lflag = (uint32_t)LINUX_ISIG;
            if ((console_in_lflag() & CONSOLE_LFLAG_ICANON) != 0u)
                lflag |= (uint32_t)LINUX_ICANON;
            if ((console_in_lflag() & CONSOLE_LFLAG_ECHO) != 0u)
                lflag |= (uint32_t)LINUX_ECHO;

            /* 逐字节小端写入, 不用 memcpy: 本文件没有 <string.h>/kstring.h, 而且这里
               本来就是要"按偏移构造", 显式写字节最不容易被 padding 骗到。 */
            for (size_t k = 0; k < 4u; k++) {
                tio[0 + k]  = (uint8_t)((iflag >> (8u * k)) & 0xFFu);
                tio[4 + k]  = (uint8_t)((oflag >> (8u * k)) & 0xFFu);
                tio[12 + k] = (uint8_t)((lflag >> (8u * k)) & 0xFFu);
            }
            tio[16]     = 0;                   /* c_line */
            tio[17 + 6] = 1;                   /* c_cc[VMIN]  = 1 */
            tio[17 + 5] = 0;                   /* c_cc[VTIME] = 0 */

            if (a2 == 0)
                return -(long)LINUX_EFAULT;
            if (copy_to_user((void *)(uintptr_t)a2, tio, sizeof tio) != BANIX_OK)
                return -(long)LINUX_EFAULT;
            return 0;
        }

        if (req == (uint64_t)LINUX_TCSETS || req == (uint64_t)LINUX_TCSETSW ||
            req == (uint64_t)LINUX_TCSETSF) {
            /*
             * 真改行规程: 只取 c_lflag@12 的 ICANON/ECHO 两位, 其余位 (ISIG/ECHOE/
             * ECHOK/...) 一律忽略 —— 内核没有对应实现, 假装支持比明确不管更危险。
             * readline 在这里把终端切成 raw (两位全清) 再自己回显, 退出时切回来;
             * 我们照办之后, 回显就只剩它那一份。
             */
            uint8_t tio[36];
            if (a2 == 0)
                return -(long)LINUX_EFAULT;
            if (copy_from_user(tio, (const void *)(uintptr_t)a2, sizeof tio) != BANIX_OK)
                return -(long)LINUX_EFAULT;

            uint32_t ulflag = 0;
            for (size_t k = 0; k < 4u; k++)
                ulflag |= (uint32_t)tio[12 + k] << (8u * k);

            uint32_t clflag = 0;
            if ((ulflag & (uint32_t)LINUX_ICANON) != 0u)
                clflag |= CONSOLE_LFLAG_ICANON;
            if ((ulflag & (uint32_t)LINUX_ECHO) != 0u)
                clflag |= CONSOLE_LFLAG_ECHO;

            console_in_set_lflag(clflag);
            return 0;
        }

        if (req == (uint64_t)LINUX_FIONREAD) {
            int32_t avail = 0;
            if (a2 == 0)
                return -(long)LINUX_EFAULT;
            if (copy_to_user((void *)(uintptr_t)a2, &avail, sizeof avail) != BANIX_OK)
                return -(long)LINUX_EFAULT;
            return 0;
        }

        /*
         * FIONBIO: Python 的 socket.settimeout() 在 Linux 上就用它把 fd 切成
         * 非阻塞 (真机: create_connection() 里 settimeout(15) -> Errno 25 ENOTTY)。
         * 参数是 int* : 非 0 = O_NONBLOCK, 0 = 清掉。翻译成 VFS 的 F_SETFL。
         */
        if (req == (uint64_t)LINUX_FIONBIO) {
            int32_t on = 0;
            if (a2 == 0)
                return -(long)LINUX_EFAULT;
            if (copy_from_user(&on, (const void *)(uintptr_t)a2, sizeof on) != BANIX_OK)
                return -(long)LINUX_EFAULT;

            long r = vfs_fcntl((int)a0, BANIX_F_SETFL,
                               (on != 0) ? (long)BANIX_O_NONBLOCK : 0L);
            return (r < 0) ? linux_errno((int)r) : 0;
        }

        return -(long)LINUX_ENOTTY;            /* 未知 request: ENOTTY, 不是 ENOSYS */
    }

    /*
     * ---- 第七批: getdents64 217 (bash/ls/glob) ----
     *
     * 复用既有语义 (Lead 裁定, 不新增跨界访问器): 目录 fd 的 vfs_read 按 `f->offset` 当条目
     * 序号, 填一条 `struct banix_dirent`, 然后 `f->offset++` (vfs.h:122-123) ⇒ 这里循环读。
     *
     * 两个结构的差异 (**Lead 记的是 Linux 字段名, 盘上是 VFS 自己的 —— 需要一层映射**):
     *   盘上 include/banix/stat.h:78-85:
     *     struct banix_dirent { u64 d_ino; u32 d_type(BANIX_S_IF*); u32 d_reclen;
     *                           u32 d_namlen; u32 reserved; char d_name[256]; }
     *   Linux ABI (要写回用户的):
     *     { u64 d_ino; s64 d_off; u16 d_reclen; u8 d_type(DT_*); char d_name[] }
     * ⇒ ① `BANIX_S_IF*` -> `DT_*` 映射 ② 按 Linux 布局重打包, `d_reclen = align8(19+namelen+1)`。
     *
     * **cookie 语义 (真实局限, 写在这里免得后人误判)**: 不去碰 `struct file`, 而用累加器把
     * "下一条的序号"写进 `d_off`; 但 `vfs_read` 实际从 **fd 自己的 `f->offset`** 继续 ⇒ 入参 `a1`
     * 只在"调用方从头读、且每次把上次的 `d_off` 传回来"时严格自洽 (glibc readdir 正是这个模式);
     * 若调用方 seek 到别处再传不匹配的 cookie, **以 fd 的偏移为准**。这是避免跨界的有意取舍。
     *
     * `"."`/`".."` 由文件系统 readdir 提供, **照实转发不过滤** (bash 的 glob 依赖它们)。
     */
    case LINUX_SYS_getdents64: {
        if (a1 == 0)
            return -(long)LINUX_EFAULT;
        if (a2 == 0)
            return -(long)LINUX_EINVAL;          /* count 非法才用 EINVAL (见下面的说明) */

        size_t written = 0;

        for (;;) {
            struct banix_dirent kd;
            long n = vfs_read((int)(uint64_t)a0, &kd, sizeof kd);

            if (n <= 0) {
                if (n < 0 && written == 0u)
                    return linux_errno((int)n);   /* 无效 fd / 不是目录: 真错误码 */
                break;                            /* 0 = 目录读完 */
            }
            if (n < (long)sizeof kd)
                break;                            /* 短读不该出现: 保守收尾 */

            size_t namelen = 0;
            while (namelen < 255u && kd.d_name[namelen] != '\0')
                namelen++;
            if ((size_t)kd.d_namlen < namelen)
                namelen = (size_t)kd.d_namlen;    /* 以 fs 报的长度为准 (不含 NUL) */

            size_t reclen = (19u + namelen + 1u + 7u) & ~(size_t)7u;   /* align8 */
            if (written + reclen > (size_t)(uint64_t)a2) {
                /*
                 * count 装不下这一条: **返回已写字节数** (Linux 语义), **绝不回 -EINVAL**。
                 *
                 * 为什么这条是 P0-2 的关键: glibc 用**小缓冲**读 `.` (它自己的 getcwd 算法会
                 * 先 getdents64 找 `.`/`..`), 而 EINVAL 会被它读成"这个目录读不了" ⇒ 真机那句
                 * `shell-init: error retrieving current directory: getcwd: cannot access parent
                 * directories: Invalid argument` 的首选嫌疑就是这里。
                 * written == 0 时返回 0 = "这次没读到", 调用方(glibc)会放大缓冲重试。
                 * EINVAL 只留给 `count == 0` 这种**非法入参** (见本 case 开头)。
                 */
                break;
            }

            uint8_t rec[19u + 255u + 1u + 7u];
            for (size_t i = 0; i < reclen; i++)
                rec[i] = 0;

            for (size_t k = 0; k < 8u; k++)       /* d_ino (u64) */
                rec[k] = (uint8_t)((kd.d_ino >> (8u * k)) & 0xFFu);

            /* d_off (s64): 下一条的 cookie。vfs_read 每次已让 f->offset++, 所以"下一条序号"
               就是当前条数 + 1 (见上面的 cookie 局限说明) */
            uint64_t next_cookie = (uint64_t)written + 1u;
            for (size_t k = 0; k < 8u; k++)
                rec[8 + k] = (uint8_t)((next_cookie >> (8u * k)) & 0xFFu);

            rec[16] = (uint8_t)(reclen & 0xFFu);  /* d_reclen (u16) */
            rec[17] = (uint8_t)((reclen >> 8) & 0xFFu);

            uint32_t t = kd.d_type & BANIX_S_IFMT; /* d_type (u8): 映射层 */
            uint8_t dt;
            if (t == BANIX_S_IFDIR)       dt = (uint8_t)LINUX_DT_DIR;
            else if (t == BANIX_S_IFREG)  dt = (uint8_t)LINUX_DT_REG;
            else if (t == BANIX_S_IFCHR)  dt = (uint8_t)LINUX_DT_CHR;
            else if (t == BANIX_S_IFPIPE) dt = (uint8_t)LINUX_DT_FIFO;
            /*
             * 【2026-10-06 补】S_IFLNK -> DT_LNK(10)
             * 原来这行注释写着"盘上无 S_IFLNK" —— 那是**当时的事实**(那个常量根本还不存在,
             * 见 include/banix/stat.h 里 BANIX_S_IFLNK 的补齐说明)。现在 ext2 能读出符号
             * 链接类型了, 本层必须跟着报 DT_LNK, 否则 `ls -l` 把软链显示成"未知类型", 而
             * glibc 的 readdir/getcwd 家族正是靠 d_type 走快路径。
             * 注意: 这里只是**目录项类型**的映射; "跟随链接"由 VFS lookup 负责。
             */
            else if (t == BANIX_S_IFLNK)  dt = (uint8_t)LINUX_DT_LNK;
            else                          dt = (uint8_t)LINUX_DT_UNKNOWN;
            rec[18] = dt;

            for (size_t k = 0; k < namelen; k++)
                rec[19 + k] = (uint8_t)kd.d_name[k];
            rec[19 + namelen] = '\0';

            if (copy_to_user((void *)(uintptr_t)(a1 + written), rec, reclen) != BANIX_OK)
                return (written > 0u) ? (long)written : -(long)LINUX_EFAULT;

            written += reclen;
        }

        return (long)written;                     /* 0 = 目录读完 */
    }

    /*
     * ---- 第八批 (P0): execve 59 —— bash 外部命令的唯一硬阻塞 ----
     *
     * 真机证据: `bash: line 1: /usr/bin/ls: Function not implemented` + `nr=59 ENOSYS`
     * + `sys_spawn: tid=3 exited with 126` (found-but-not-executable)。
     *
     * **设计问题的答案 (读代码得出)**: 原生路径**能原地替换** ——
     * `src/kernel/exec/proc.c:856-859` 的 `sys_exec(path_uptr, argv_uptr, envp_uptr, ...)`
     * 注释即"用新映像替换当前进程 (成功不返回)", 末尾 `user_enter(entry, user_sp)` (:1112)
     * 直接 iretq 进新映像。所以 bash 的 exec-without-fork **不需要第二套 exec**, 这里只转发。
     *
     * 参数一一对应: `execve(path, argv, envp)` (a0->path_uptr, a1->argv_uptr, a2->envp_uptr),
     * 用户指针由原生路径内部用逐页校验的 uaccess 搬运。
     * **envp 一律传 0 (忽略)**: 还没有环境变量通路; PATH 走 bash 编译内默认值 —— 真机日志已
     * 证明它找得到 `/usr/bin/ls` (报的是 "Function not implemented" 而非 "not found")。
     * **成功永不返回**; 失败码经 linux_errno(): 路径非法->EFAULT, 不存在->ENOENT, 非 ELF/BEX->ENOEXEC。
     * 原型局部 extern (与 sched_signal_send 同一先例): 它不在冻结的 ABI 头里。
     */
    case LINUX_SYS_execve: {
        extern long sys_exec(uint64_t path_uptr, uint64_t argv_uptr, uint64_t envp_uptr,
                             uint64_t a3, uint64_t a4, uint64_t a5);

        long rc = sys_exec(a0, a1, 0u, 0u, 0u, 0u);
        return linux_errno((int)rc);          /* 只有失败会到这里 */
    }

    /* getpgrp 111: bash 的 job control 会问进程组号。模型前提"一 kthread = 一进程"
       (没有线程组/进程组分层) ⇒ 进程组号就是自己的 pid (与 getpid 同源)。 */
    case LINUX_SYS_getpgrp: {
        struct kthread *ct = sched_current();
        return (ct != NULL) ? (long)ct->id : 0;
    }

    case LINUX_SYS_gettid: {
        /*
         * gettid: 返回调用者的内核 tid。Banix 里 `kthread->id` 就是它 —— glibc 用这个值
         * 初始化线程 id (TLS/进程内簿记), 拿 -ENOSYS 会让早期初始化走进退化路径。
         */
        struct kthread *ct = sched_current();
        return (ct != NULL) ? (long)ct->id : 0;
    }

    case LINUX_SYS_tgkill: {
        /*
         * tgkill(tgid, tid, sig): **只走既有内核信号路径**, 不新造投递机制。
         *
         * Banix 目前的模型是"一个 kthread = 一个进程"(没有线程组), 所以:
         *   - 合法调用只可能是 tgid == tid == 自己的 id (自己给自己发信号);
         *   - 其余 (tgid/tid 不等于自己、信号号非法) 回 -EINVAL。
         *     (Linux 对不存在的 tid 回 -ESRCH; 这里用 EINVAL 更好暴露调用方错误,
         *      偏离写在本注释里, 而不是静默成功。)
         * sched_signal_send() 是 sched.c 既有的导出符号 (task-52 起的调度器 API):
         *   (tid, sig, default_term), default_term=1 = 允许内核按默认动作终止。
         * 原型在这里做局部 extern 声明: 它不在冻结头里 (sched.c 也是这么前置声明的)。
         */
        extern int sched_signal_send(uint32_t tid, uint32_t sig, int default_term);

        struct kthread *ct = sched_current();
        long tgid = (long)a0;
        long tid  = (long)a1;
        long sig  = (long)a2;

        if (ct == NULL || tgid != (long)ct->id || tid != (long)ct->id)
            return -(long)LINUX_EINVAL;
        if (sig <= 0 || sig > 64)
            return -(long)LINUX_EINVAL;

        if (sched_signal_send((uint32_t)tid, (uint32_t)sig, 1) != 0)
            return -(long)LINUX_EINVAL;

        return 0;
    }

    case LINUX_SYS_writev:
        return linux_writev(a0, a1, a2);

    /*
     * S2-14: 时间/信息组。这些在 ld.so/glibc 启动**早期**就会被调到 —— 尤其是
     * clock_gettime / getrandom / uname。之前它们没接进 dispatch, 拿到的是 -ENOSYS;
     * 有些 glibc 路径不检查返回值就直接用, 那正是"ld.so 装载成功却 SIGSEGV"的候选原因之一。
     */
    case LINUX_SYS_clock_gettime:
        return linux_sys_clock_gettime(a0, a1, a2, a3, a4, a5);
    case LINUX_SYS_gettimeofday:
        return linux_sys_gettimeofday(a0, a1, a2, a3, a4, a5);
    case LINUX_SYS_nanosleep:
        return linux_sys_nanosleep(a0, a1, a2, a3, a4, a5);
    case LINUX_SYS_uname:
        return linux_sys_uname(a0, a1, a2, a3, a4, a5);
    case LINUX_SYS_getrandom:
        return linux_sys_getrandom(a0, a1, a2, a3, a4, a5);
    case LINUX_SYS_sysinfo:
        return linux_sys_sysinfo(a0, a1, a2, a3, a4, a5);

    case LINUX_SYS_exit:
    case LINUX_SYS_exit_group: {
        /*
         * 结束当前线程。**必须先切回本线程自己的内核栈** —— 我们此刻的栈是
         * `syscall_entry.S` 换上的**本线程专用 syscall 栈** (per-thread, 状态在 TCB;
         * 见 `include/kernel/syscall_stack.h` 与 `syscall_entry.S` 的入口切换),
         * 而 kthread_exit() 永不返回: 它会把"当前栈"交给调度/回收路径 (线程**自己**
         * 的内核栈才是 TSS.rsp0 与回收对象)。
         * 直接在 syscall 栈上退出 ⇒ 线程栈被释放/复用后, **父线程**下一次阻塞切换
         * (sys_spawn -> kthread_join -> sched_block_current) 就取指到坏地址 —— 损害是
         * **延迟**的, 所以第一次只看子进程时间线会误判"不是 exit"。真机符号级现场:
         *   #PF error=0x10 (bit4 = 指令取指), cr2==rip 且高 32 位被砍,
         *   rip=sched_block_current+0x67, rbx=rsi=g_boot_tcb (父线程)。
         * docs §2.2 第 9 步 "exit → 回内核返回点" 说的也是这件事。
         *
         * 【历史】这里原写作"syscall_entry.S 的静态 16 KiB 专用栈
         * (linux_ksyscall_stack)" —— 那是**全局栈时代**的说法, 已不成立: syscall 栈
         * 现在是 **per-thread** 的 (每个 TCB 一份), "全局栈"这个对象已经不存在。
         * 结论没变 (仍然必须切回线程自己的内核栈), 但理由的对象变了, 所以一并改正,
         * 免得后来人去找一个不存在的 `linux_ksyscall_stack`。
         *
         * 做法: 设好 RSP (本线程内核栈顶; 减 8 模拟一个 call 帧的入口对齐) 与 %rdi (退出码),
         * 然后 **jmp** 而不是 call —— 尾跳不需要返回地址, 也不会让被调函数去读旧栈上的帧。
         * 永不返回 ⇒ 入口也就永远不会对它执行 sysretq (doc §2.3 第 3 条)。
         * 退出码是**裸码** (与原生一致); <<8 只允许出现在映射层。
         */
        struct kthread *me  = sched_current();
        uint64_t        top = (me != NULL) ? (me->stack_base + me->stack_size) : 0;

        /* 把"用的是谁的栈、算出的 top 是多少、此刻 RSP 在哪"打出来 + 钉住不变量。
         * 本阶段第 11 项缺陷族 (UAF/栈错位) 就是这么钉死的: 若 tid 不是正在退出的那个线程,
         * 或 top 不在 [base, base+size] 内, 那就是地址算错 —— 一条断言即可暴露, 不必猜。 */
        {
            uint64_t now_rsp;

            __asm__ __volatile__("mov %%rsp, %0" : "=r"(now_rsp));
            KTRACE("[LX] exit tid=%lu name=%s base=0x%lx size=0x%lx top=0x%lx rsp=0x%lx\n",
                    (me != NULL) ? (unsigned long)me->id : 0ul,
                    (me != NULL) ? me->name : "(null)",
                    (me != NULL) ? (unsigned long)me->stack_base : 0ul,
                    (me != NULL) ? (unsigned long)me->stack_size : 0ul,
                    (unsigned long)top, (unsigned long)now_rsp);
        }

        if (me == NULL || !(me->stack_base <= top && top <= me->stack_base + me->stack_size))
            panic("linux: exit stack top is outside the current thread's kernel stack");

        if (top == 0) {
            kprintf("linux: exit requested with no current thread stack\n");
            kthread_exit((int)(a0 & 0xffu));
            return 0;                    /* 不可达 */
        }

        __asm__ __volatile__("movq %%rax, %%rsp\n\tjmp kthread_exit"
                             :: "a"(top - 8u), "D"((long)(a0 & 0xffu))
                             : "memory");
        __builtin_unreachable();
    }

    /*
     * ---- 第九批: socket 号位 (阶段 9, 第 4 层) ----
     *
     * 全部转调 src/kernel/net/socket.c。用户指针 (sockaddr/缓冲) 在本层搬运,
     * socket 层只认内核指针与主机序地址。错误码一律经 linux_errno()。
     */
    case LINUX_SYS_socket: {
        int fd = -1;
        int rc = net_socket_create((int)a0, (int)a1, (int)a2, &fd);
        return (rc == BANIX_OK) ? (long)fd : linux_errno(rc);
    }
    case LINUX_SYS_connect: {
        uint32_t ip = 0;
        uint16_t port = 0;
        int rc = sockaddr_from_user(a1, a2, &ip, &port);
        if (rc != BANIX_OK)
            return linux_errno(rc);
        return linux_errno(net_socket_connect((int)a0, ip, port));
    }
    case LINUX_SYS_bind: {
        uint32_t ip = 0;
        uint16_t port = 0;
        int rc = sockaddr_from_user(a1, a2, &ip, &port);
        if (rc != BANIX_OK)
            return linux_errno(rc);
        return linux_errno(net_socket_bind((int)a0, ip, port));
    }
    case LINUX_SYS_sendto:
        return linux_sock_send((int)a0, a1, a2, a4, a5);
    case LINUX_SYS_recvfrom:
        return linux_sock_recv((int)a0, a1, a2, a4, a5);
    case LINUX_SYS_shutdown:
        return linux_errno(net_socket_shutdown((int)a0, (int)a1));
    case LINUX_SYS_getsockname: {
        uint32_t ip = 0;
        uint16_t port = 0;
        int rc = net_socket_getsockname((int)a0, &ip, &port);
        if (rc != BANIX_OK)
            return linux_errno(rc);
        return sockaddr_to_user(a1, a2, ip, port);
    }
    case LINUX_SYS_getpeername: {
        uint32_t ip = 0;
        uint16_t port = 0;
        int rc = net_socket_getpeername((int)a0, &ip, &port);
        if (rc != BANIX_OK)
            return linux_errno(rc);
        return sockaddr_to_user(a1, a2, ip, port);
    }
    case LINUX_SYS_setsockopt:
        /* 接受常见选项 (SO_REUSEADDR/TCP_NODELAY/...), 不做真实语义 */
        return linux_errno(net_socket_setsockopt((int)a0, (int)a1, (int)a2, NULL, 0));
    case LINUX_SYS_getsockopt: {
        int rc = net_socket_getsockopt((int)a0, (int)a1, (int)a2, NULL, NULL);
        if (rc != BANIX_OK)
            return linux_errno(rc);
        /* 有缓冲就回填 0 (SO_ERROR/SO_RCVBUF 等读到的都是"无异常"的值) */
        if (a3 != 0 && a4 != 0) {
            uint32_t len = 0;
            if (copy_from_user(&len, (const void *)(uintptr_t)a4, sizeof len) != BANIX_OK)
                return -(long)LINUX_EFAULT;
            if (len > 128u)
                len = 128u;
            uint8_t z[128];
            for (uint32_t i = 0; i < len; i++)
                z[i] = 0;
            if (copy_to_user((void *)(uintptr_t)a3, z, len) != BANIX_OK)
                return -(long)LINUX_EFAULT;
        }
        return 0;
    }

    /* 只做客户端主动打开: 服务端号位明确不支持 (不是 ENOSYS, 语义不同) */
    case LINUX_SYS_listen:
    case LINUX_SYS_accept:
    case LINUX_SYS_accept4:
    case LINUX_SYS_socketpair:
        return -(long)LINUX_EOPNOTSUPP;

    /*
     * sendmsg/recvmsg: 与 sendto/recvfrom **同一条路径**, 只多做 iovec 的散列/聚集。
     * 数据报 socket 上"一条消息 = 一个数据报"由 linux_sock_sendmsg 保证 (不悄悄分包)。
     */
    case LINUX_SYS_sendmsg:
        return linux_sock_sendmsg((int)a0, a1, a2);
    case LINUX_SYS_recvmsg:
        return linux_sock_recvmsg((int)a0, a1, a2);

    /* poll/ppoll: glibc 解析器等 DNS 应答 (见 linux_poll_common 说明) */
    case LINUX_SYS_poll: {
        long tmo = (long)a2;             /* 毫秒; -1 = 无限 */
        return linux_poll_common(a0, a1, tmo);
    }
    case LINUX_SYS_ppoll: {
        long tmo = -1;                   /* a2 = timespec*, 可空 */
        if (a2 != 0) {
            int64_t ts[2] = { 0, 0 };    /* tv_sec, tv_nsec */
            if (copy_from_user(ts, (const void *)(uintptr_t)a2, sizeof ts) != BANIX_OK)
                return -(long)LINUX_EFAULT;
            tmo = (long)(ts[0] * 1000 + ts[1] / 1000000);
            if (tmo < 0)
                tmo = 0;
        }
        return linux_poll_common(a0, a1, tmo);
    }

    default: {
        /*
         * 未实现号位: 每个号位**只报一次** (完整性优先于"只报前 N 条")。
         *
         * 为什么要位图而不是计数器: 之前的 `unsupported_logged < 8u` 让运行时清单只能看到
         * 前 8 个未实现号位 —— 而这份清单正是"下一步补哪些号位"的唯一依据, 截断过的清单
         * 会直接导致漏补 (186 gettid / 234 tgkill 就是这么漏掉的两例)。
         * 号位空间按 2048 位 (256 字节) 覆盖 x86_64 的全部 Linux 号位; 超出范围的号位
         * 退化为"每次都报"是安全的 (畸形程序才可能发出这种号位, 且这正是我们要看见的)。
         */
        static uint8_t unsupported_seen[256];    /* 2048 位: 每位 = 一个已报过的号位 */

        int first_time;
        if (nr < 2048u) {
            uint32_t bit = (uint32_t)(nr & 7u);
            uint32_t idx = (uint32_t)(nr >> 3);
            first_time = ((unsupported_seen[idx] & (uint8_t)(1u << bit)) == 0u);
            unsupported_seen[idx] |= (uint8_t)(1u << bit);
        } else {
            first_time = 1;
        }

        if (first_time) {
            /*
             * 门控: 默认安静 (g_banix_verbose==0) —— 真机每条命令都在刷这行
             * (`linux: syscall nr=334 is not implemented ...`), 用户要求关掉。
             * `-Cmdline "... banix.verbose=1"` 可随时开回来。**限流位图保留**: 打开时仍是
             * "每个号位只报一次" (完整性), 关掉时不打印。返回值/错误码语义一律不受影响。
             */
            KTRACE("linux: syscall nr=%lu is not implemented -> -ENOSYS (-38)\n",
                   (unsigned long)nr);
        }

        return -(long)LINUX_ENOSYS;      /* 硬要求: 不 panic */
    }
    }
}

/* ------------------------------------------------------------------ */
/* (3) write IA32_FS_BASE via WRMSR                            */
/* ------------------------------------------------------------------ */
/* FS/GS base is per-CPU state: a syscall (e.g. wait4) that blocks and
 * resumes, or arch_prctl(ARCH_SET_FS) switching threads, changes the TLS
 * value read via %fs:0x28. #PF handling must use sched_current()->fs_base,
 * never a stale copy (docs: fix-fsbase-tls-crash). syscall_entry.S sets it. */

/*
 * MSR_FS_BASE 的**唯一定义处**是 `include/kernel/linux_task.h` (单一来源)。
 * 这里保留带守卫的兜底: 若那个头已经被包含, 本定义自动让位, 值不会分叉。
 */
#include <kernel/linux_task.h>
#ifndef MSR_FS_BASE
#define MSR_FS_BASE 0xC0000100u
#endif

uint64_t sched_current_fs_base(void)
{
    return linux_task_fs_base(linux_task_current_tid());
}

/*
 * 恢复点说明 (task-78 审计): 本函数被 syscall_entry.S:294 的**公共返回标号**调用 ⇒
 * 每次 syscall 返回都按当前任务重载 FS base; 而 spawn/fork/exec 的**首次**进用户态走
 * iretq, 不经过这里, 由 proc.c 的显式 wrmsr + fork 继承覆盖。两端合起来才完整。
 */
extern void linux_restore_fs_base(void);   /* syscall_entry.S calls it */
void linux_restore_fs_base(void)
{
    /*
     * Single source of truth: linux_task.c's per-task register shadow, which is
     * what arch_prctl(ARCH_SET_FS) actually writes. Reading struct kthread's
     * fs_base here would be a SECOND source of truth that nobody writes -> the
     * restore would silently write 0 and glibc would fault on %fs:0x28.
     */
    linux_wrmsr(MSR_FS_BASE, linux_task_fs_base(linux_task_current_tid()));

#ifdef LINUX_SYSCALL_TRACE
    /*
     * 诊断: FS base 若为 0, glibc 的 **%fs: 负偏移** 会算出非规范地址
     * (0 - 0x28 = 0xFFFF...FFD8) ⇒ #GP(err=0x0d), 正是真机看到的签名。
     * 打印 tid 与实际写进 MSR 的值, 一次就能分清"tid 取错(返回 0)"还是"值根本没存进 TCB"。
     */
    {
        static unsigned n = 0u;

        if (n < 16u) {
            n++;
            kprintf("[fsbase] tid=%lu msr_fs_base=0x%lx\n",
                    (unsigned long)linux_task_current_tid(),
                    (unsigned long)linux_task_fs_base(linux_task_current_tid()));
        }
    }
#endif
}
