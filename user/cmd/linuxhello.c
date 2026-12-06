/*
 * Banix — L0 验收 fixture: 一个**直接发 Linux `syscall`** 的静态程序
 *
 * 它**不用** user/lib/syscall.h 的 `int $0x80` 封装 —— 那测的是原生 ABI; 本程序测的是
 * 阶段 7 L0 新加的 `syscall`/`sysretq` 入口 (docs/linux-abi.md §2)。
 *
 * 三个动作 (号位取自 docs/linux-abi.md §1):
 *   write(1, "hi\n", 3)   nr=1   期望返回 3
 *   getuid()              nr=102 **故意的未实现号位**, 期望返回 -38 (= -ENOSYS, Linux 数值)
 *   exit(0)               nr=60
 *
 * 为什么必须打印 getuid 的返回值: 那是"未实现号位返回 -ENOSYS 且**内核不 panic**"的判据 ——
 * 没有这一项, 只能证明 write 能用, 证明不了"未知号位不会打死内核"。
 *
 * 打印用自己手写的最小十进制转换 + write(1,...): 本程序 -nostdlib, 没有 printf, 也不能
 * 依赖 libc。整个文件不碰浮点/SSE (用户构建的 $UFLAGS 也禁了它们)。
 *
 * 注意: 不能用 `-LINUX_ENOSYS` 之类依赖内核头; 期望值就按 Linux 数值写 -38。
 */

typedef unsigned long u64;
typedef long          i64;

/*
 * 完整入口: nr + 六个参数, 对应 Linux x86-64 的
 *   nr=rax, a0..a5 = rdi, rsi, rdx, r10, r8, r9
 * (rcx/r11 是 `syscall` 指令自己的副作用: 返回到 rcx、rflags 到 r11 —— 所以必须
 *  在 clobber 列表里声明, 否则编译器可能把它们当活值。)
 *
 * 【为什么要有 5 参包装】mmap 是**六个**参数 (addr,len,prot,flags,fd,offset), 而其余
 * 号位最多用到 a3。若把本函数直接改成 7 参, 全部既有调用点都得补两个 0 —— 那是把
 * "改一处"变成"改十处", 而且正是上一版踩过的"参数个数/位置错位"那类事故的温床。
 * 所以: 7 参真实入口 + 5 参包装, **既有调用点一字不改**。
 */
static i64 lsys6(i64 nr, i64 a0, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5)
{
    i64 ret;
    register i64 r10 __asm__("r10") = a3;
    register i64 r8 __asm__("r8") = a4;
    register i64 r9 __asm__("r9") = a5;

    __asm__ __volatile__("syscall"
                         : "=a"(ret)
                         : "a"(nr), "D"(a0), "S"(a1), "d"(a2),
                           "r"(r10), "r"(r8), "r"(r9)
                         : "rcx", "r11", "memory");

    return ret;
}

static i64 lsys(i64 nr, i64 a0, i64 a1, i64 a2, i64 a3)
{
    return lsys6(nr, a0, a1, a2, a3, 0, 0);
}

static i64 put(const char *s, u64 n)
{
    /*
     * write(fd=1, buf, count) —— 三个参数一个都不能错位:
     *   Linux x86-64: a0=%rdi fd, a1=%rsi buf, a2=%rdx count。
     * 原来这里写成 lsys(1, s, n, 0, 0) ⇒ fd=指针、buf=3、**count=0** ⇒ linux_write 在
     * `len == 0` 就返回 0: 指纹是"write 返回 0 + 串口零输出 + vfs_write 从未被调用",
     * 而**无参的 getuid 完全正常** —— 只有"参数编组错位"才会长这样 (无参调用看不见)。
     */
    return lsys(1, 1, (i64)(u64)(const void *)s, (i64)n, 0);
}

/*
 * 往缓冲里追加一个十进制数 (含负号), 返回新的写入位置。
 *
 * 【为什么用"拼缓冲 + 单次 write"而不是逐段 write】判据要的是**连续子串**
 * (`uid_rc=-38`)。逐段 write 会被任何插桩 (如 VFS_TRACE) 插到中间, 让判据永远
 * 不可能连续匹配 —— 那是判据被实现拖累。改法是**让实现满足判据**。
 */
static int app_dec(char *buf, int i, i64 v)
{
    char tmp[24];
    int  j = 24;
    u64  u;

    if (v < 0) {
        buf[i++] = '-';
        u        = (u64)0 - (u64)v;     /* 无符号累计, 避免 INT64_MIN 取负的 UB */
    } else {
        u = (u64)v;
    }

    do {
        tmp[--j] = (char)('0' + (int)(u % 10u));
        u /= 10u;
    } while (u != 0);

    while (j < 24)
        buf[i++] = tmp[j++];

    return i;
}

int main(int argc, char **argv, char **envp)
{
    char line[64];
    int  i = 0;

    (void)argc; (void)argv; (void)envp;

    /*
     * 两次 write 各自**一次写完一整行** —— 判据要的是**连续子串** (`^hi$` / `uid_rc=-38`)。
     * 上一版把 uid_rc= / 数字 / 换行分成多次 write, 于是任何插桩 (VFS_TRACE) 都会插到中间,
     * 让 `uid_rc=-38` 在串口流里永远不连续 —— 那是判据被实现拖累。改法**: 让实现满足判据**。
     */
    i64 w   = put("hi\n", 3);          /* nr=1  write: 一次写完整行 */
    i64 uid = lsys(102, 0, 0, 0, 0);   /* nr=102 getuid (未实现, 期望 -38) */

    const char *pfx = "uid_rc=";
    while (*pfx != '\0')
        line[i++] = *pfx++;
    i = app_dec(line, i, uid);
    line[i++] = '\n';
    i64 uid_w = lsys(1, 1, (i64)(u64)(const void *)line, (i64)i, 0);

    if (w != 3 || uid_w != (i64)i) {   /* 短写也要看得见, 免得"什么都没写"被当成功 */
        char bad[64];
        int  k = 0;

        pfx = "write_bad\n";
        while (*pfx != '\0')
            bad[k++] = *pfx++;
        (void)lsys(1, 1, (i64)(u64)(const void *)bad, (i64)k, 0);
    }

    /* ---- L1a-T2: mmap / mprotect / munmap ----
     * mmap_ok 只有在**写入 3 个不同页并逐页读回比对**都成功后才是 1。
     * mprotect 之后**绝不再写** (改成只读后再写会把自己打死 —— 那正是不要做的实验)。
     * 每行结果用**单次 write** 输出整行, 判据才可能连续匹配。 */
    {
        /* mmap 是六个参数 ⇒ 必须走 lsys6: addr,len,prot,flags,fd,offset */
        i64 va = lsys6(9, 0, 0x3000, 3 /*READ|WRITE*/, 0x22 /*PRIVATE|ANONYMOUS*/, 0, 0);
        int ok = 0;

        if (va > 0) {
            int good = 1;
            int pg;

            for (pg = 0; pg < 3; pg++) {
                u64 *q = (u64 *)((u64)va + (u64)pg * 4096u);

                q[0]   = 0x1111000000000000ull + (u64)pg;
                q[511] = 0x2222000000000000ull + (u64)pg;
            }

            for (pg = 0; pg < 3; pg++) {
                u64 *q = (u64 *)((u64)va + (u64)pg * 4096u);

                if (q[0] != 0x1111000000000000ull + (u64)pg ||
                    q[511] != 0x2222000000000000ull + (u64)pg)
                    good = 0;
            }

            ok = good;
        }

        i = 0;
        pfx = "mmap_ok=";
        while (*pfx != '\0')
            line[i++] = *pfx++;
        line[i++] = (char)('0' + ok);
        line[i++] = '\n';
        (void)lsys(1, 1, (i64)(u64)(const void *)line, (i64)i, 0);

        i64 mp = (va > 0) ? lsys(10, (i64)va, 0x3000, 1 /*READ*/, 0) : -1;

        i = 0;
        pfx = "mprot_ok=";
        while (*pfx != '\0')
            line[i++] = *pfx++;
        line[i++] = (char)('0' + ((mp == 0) ? 1 : 0));
        line[i++] = '\n';
        (void)lsys(1, 1, (i64)(u64)(const void *)line, (i64)i, 0);

        i64 mu = (va > 0) ? lsys(11, (i64)va, 0x3000, 0, 0) : -1;

        i = 0;
        pfx = "munmap_ok=";
        while (*pfx != '\0')
            line[i++] = *pfx++;
        line[i++] = (char)('0' + ((mu == 0) ? 1 : 0));
        line[i++] = '\n';
        (void)lsys(1, 1, (i64)(u64)(const void *)line, (i64)i, 0);
    }

    lsys(60, 0, 0, 0, 0);              /* nr=60 exit(0): 不返回 */
    for (;;) {                         /* 不可达; 万一 exit 没生效也不要掉回 CRT */
    }
}
