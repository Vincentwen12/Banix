/*
 * Banix — p7test: 阶段 7 的用户态验收 fixture
 *
 * 由内核自测的 demand / fork / fault 模式经 SYS_spawn 拉起, 参数是模式名:
 *
 *   p7test demand   —— 按需分页与栈增长
 *     1. 把 brk 抬高 3 页, 然后**逐页首次访问**;
 *     2. 首次读到的字节必须是 **0** (匿名页初值为 0 —— 若不成立就是信息泄漏:
 *        上一个进程的残留数据); 检查完再写图案;
 *     3. 递归消耗约 32 KiB 栈 —— 超过"进入用户态时已映射的那一页", 但留在
 *        VSPACE_STACK_MAX (64 KiB) 之内, 于是栈页被按需补上;
 *     4. 打印统计行并 exit 0。
 *
 *   p7test fork     —— fork 的语义
 *     1. fork(): 子进程拿到 0、父进程拿到子 tid;
 *     2. **隔离**: 子进程改一个可写全局量, 父进程读到的必须还是旧值;
 *     3. 子进程 getppid() 必须等于父进程的 pid;
 *     4. 父进程 wait(&st) 拿到子 tid 且 st == **裸退出码** (子进程 exit(7) -> 7,
 *        不是 POSIX 的 7<<8 = 1792 —— 见 banix/syscall.h 的编码说明);
 *     5. 再 wait 一次必须 -BANIX_ECHILD (孩子已经收过了);
 *     6. 打印统计行并 exit 0。
 *
 *   p7test segv     —— 用户态越界访问
 *     直接写一个未映射的地址。**预期: 进程被 SIGSEGV 终止, 退出码 139**
 *     (128 + 11, 见 kernel/signal.h 的默认动作表), 而不是把内核拖进 panic。
 *
 * 退出码: 0 = 全部断言通过; 非 0 = 失败条数 (封顶 255)。
 * 没有 libc: 下面几个 static 函数就是本程序全部的"运行时"。
 */

#include <stdint.h>

#include <banix/error.h>
#include <banix/syscall.h>

#include "../lib/syscall.h"

#define STDOUT_FD 1

/* ---- 极简运行时 ---------------------------------------------------------- */

static uint64_t s_len(const char *s)
{
    uint64_t n = 0;

    while (s[n] != '\0')
        n++;
    return n;
}

static void out(const char *s)
{
    (void)banix_write(STDOUT_FD, s, s_len(s));
}

static void out_dec(uint64_t v)
{
    char     tmp[24];
    int      n = 0;

    if (v == 0ull) {
        out("0");
        return;
    }
    while (v > 0ull && n < (int)sizeof tmp) {
        tmp[n++] = (char)('0' + (int)(v % 10ull));
        v /= 10ull;
    }
    while (n-- > 0)
        (void)banix_write(STDOUT_FD, &tmp[n], 1u);
}

static void out_hex(uint64_t v)
{
    static const char digits[] = "0123456789abcdef";
    char              tmp[18];
    int               n = 0;

    out("0x");
    if (v == 0ull) {
        out("0");
        return;
    }
    while (v > 0ull && n < 16) {
        tmp[n++] = digits[v & 0xfull];
        v >>= 4;
    }
    while (n-- > 0)
        (void)banix_write(STDOUT_FD, &tmp[n], 1u);
}

static int s_streq(const char *a, const char *b)
{
    while (*a != '\0' && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

/* 失败计数: 每个模式最后用它决定退出码 */
static int g_fails;

static void check(int cond, const char *what)
{
    if (!cond) {
        out("[p7test] FAIL: ");
        out(what);
        out("\n");
        g_fails++;
    }
}

/* ---- 可写全局量: fork 的隔离性就靠它 ------------------------------------- */

static volatile uint64_t g_shared = 0x1111111111111111ull;

/* ---- demand: 按需分页 + 栈增长 ------------------------------------------- */

/*
 * 递归消耗栈。frame 里放一个 1 KiB 的数组, 让每次递归都真的推进栈指针 (编译器
 * 不能把它优化掉 —— 数组要被写且内容参与求和)。
 * 深度 32 => 约 32 KiB, 比"进入用户态时已映射的那一页"大得多, 又留在
 * VSPACE_STACK_MAX (64 KiB) 之内。
 */
static volatile uint64_t g_stack_sink;

static void deep(int n)
{
    volatile char pad[1024];

    pad[0] = (char)n;
    pad[1023] = (char)(n ^ 0x5A);
    g_stack_sink += (uint64_t)(unsigned char)pad[0];
    g_stack_sink += (uint64_t)(unsigned char)pad[1023];

    if (n > 0)
        deep(n - 1);
}

static int mode_demand(void)
{
    const uint64_t page = 4096ull;
    const uint64_t pages = 3ull;

    /* 1) 当前 brk, 然后抬高 3 页 (只应移动指针, 不该立刻分配) */
    int64_t base = banix_brk(NULL);

    out("[p7test] demand: brk base=");
    out_hex((uint64_t)base);
    out("\n");

    if (base <= 0) {
        check(0, "banix_brk(NULL) did not return the current break");
        return g_fails;
    }

    int64_t grown = banix_brk((void *)(uintptr_t)((uint64_t)base + pages * page));

    out("[p7test] demand: brk grown=");
    out_hex((uint64_t)grown);
    out("\n");

    check(grown == base + (int64_t)(pages * page), "brk did not move by 3 pages");
    if (g_fails != 0)
        return g_fails;

    /* 2) 逐页首次访问: 先读 (必须是 0 = 匿名页零填), 再写图案 */
    int zero_ok = 1;

    for (uint64_t i = 0; i < pages; i++) {
        volatile unsigned char *p = (volatile unsigned char *)(uintptr_t)((uint64_t)base + i * page);

        if (*p != 0u)
            zero_ok = 0;

        *p = (unsigned char)(0xA0u + (unsigned)i);

        if (*p != (unsigned char)(0xA0u + (unsigned)i))
            zero_ok = 0;
    }

    out("[p7test] demand: touched=");
    out_dec(pages);
    out(" zero_fill=");
    out(zero_ok ? "ok" : "BAD");
    out("\n");

    /* 匿名页初值必须是 0: 否则上一个进程的残留数据对用户可见 = 信息泄漏 */
    check(zero_ok, "a fresh anonymous page was not zero-filled (information leak)");

    /* 3) 栈增长: 递归 32 层, 每层约 1 KiB */
    deep(32);

    out("[p7test] demand: stack sink=");
    out_dec(g_stack_sink);
    out("\n");

    return g_fails;
}

/* ---- fork: 语义与隔离 ---------------------------------------------------- */

static int mode_fork(void)
{
    const uint64_t before = g_shared;
    int64_t        pid    = banix_fork();

    if (pid < 0) {
        out("[p7test] fork: failed rc=");
        out_dec((uint64_t)(-pid));
        out("\n");
        check(0, "banix_fork() returned an error");
        return g_fails;
    }

    if (pid == 0) {
        /* ---------- 子进程 ---------- */
        int64_t ppid = banix_getppid();

        out("[p7test] fork: CHILD ppid=");
        out_dec((uint64_t)ppid);
        out("\n");

        /* 子进程改共享量: 父进程不该看见 */
        g_shared = 0x2222222222222222ull;

        if (g_shared != 0x2222222222222222ull)
            banix_exit(9);           /* 子进程自己的失败码, 父进程会看到 9 */

        banix_exit(7);               /* 判决性: 父进程的 wait 必须拿到 **7** */
    }

    /* ---------- 父进程 ---------- */
    out("[p7test] fork: PARENT child=");
    out_dec((uint64_t)pid);
    out("\n");

    /* 隔离性: 父进程自己的 g_shared 必须是 fork 之前的值 */
    check(g_shared == before, "the child's write was visible in the parent (no isolation)");

    /* 等子进程; status 是**裸退出码** (不是 POSIX 的 <<8) */
    int     status = -1;
    int64_t wpid   = banix_wait(&status);

    out("[p7test] fork: wait pid=");
    out_dec((uint64_t)wpid);
    out(" status=");
    out_dec((uint64_t)status);
    out("\n");

    check(wpid == pid, "wait() returned a different pid than fork() did");
    check(status == 7, "wait() status is not the raw exit code 7 (POSIX <<8 would give 1792)");

    /* 同一个孩子只能收一次 */
    int64_t again = banix_wait(&status);

    out("[p7test] fork: second wait=");
    out_dec((uint64_t)again);
    out("\n");

    check(again == (int64_t)BANIX_ECHILD, "a second wait() did not return -ECHILD");

    return g_fails;
}

/* ---- segv: 用户态越界 -> SIGSEGV -> 139 ---------------------------------- */

static int mode_segv(void)
{
    out("[p7test] segv: about to write an unmapped address\n");

    /* 这个地址在所有 VMA 之外 (低于 VSPACE_STACK_MAX 覆盖的栈区, 也不是 brk),
     * 所以 #PF 的用户态路径会给出 SIGSEGV, 而不是补页。 */
    *(volatile uint64_t *)(uintptr_t)0x0000000000ff0000ull = 0xdeadbeefull;

    /* 不该到这里 */
    out("[p7test] segv: SURVIVED the wild write (the fault was not delivered)\n");
    return 99;
}

/* ---- ud2: 用户态非法指令 -> 内核不得 panic, 必须发 SIGSEGV -> 139 ----------- */

static int mode_ud2(void)
{
    out("[p7test] ud2: about to execute an illegal instruction\n");

    /*
     * ud2 是**确定的**非法指令: CPU 一定以 #UD (向量 6) 陷入内核。
     * 它与 segv 覆盖的是**不同的一条向量**: segv 走 #PF (14), 这里走 #UD (6);
     * 而阶段 7 之前 idt.c 的通用兜底是"一律 panic" —— 于是这条路径会把整机打死
     * (现场 `exception 0x06 (#UD) rip=... cs=0x0053`), 把一个用户程序的非法指令
     * 放大成所有验收套件全红。
     * 期望与 segv 一致: 内核按 cs 的 RPL 分流 -> signal_send_current(SIGSEGV)
     * -> 终止发生在调度边界的确定性检查点 -> 退出码 128+11 = 139; **绝不 panic**。
     * 用内联汇编而不是 __builtin_trap(): 后者的展开依赖编译器, 而我们要一条确定的 #UD。
     */
    __asm__ __volatile__("ud2");

    /* 不该到这里 */
    out("[p7test] ud2: SURVIVED the illegal instruction (no #UD delivered)\n");
    return 99;
}

/* ---- main ---------------------------------------------------------------- */

int main(int argc, char **argv, char **envp)
{
    (void)envp;

    if (argc < 2 || argv == NULL || argv[1] == NULL) {
        out("[p7test] usage: p7test demand|fork|segv|ud2\n");
        return 2;
    }

    if (s_streq(argv[1], "demand"))
        return mode_demand() & 0xff;
    if (s_streq(argv[1], "fork"))
        return mode_fork() & 0xff;
    if (s_streq(argv[1], "segv"))
        return mode_segv() & 0xff;
    if (s_streq(argv[1], "ud2"))
        return mode_ud2() & 0xff;

    out("[p7test] unknown mode\n");
    return 2;
}
