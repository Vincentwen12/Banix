/*
 * Banix — 阶段 4 的第一个用户态程序 (init)。
 *
 * 它同时是"内核把控制权交到 Ring 3"这件事的最小验证体:
 *   1. 能跑起来  -> 打印 "hello banix user";
 *   2. 系统调用通 -> abi_version() / getpid() 的返回值正确;
 *   3. 用户内存可访问 -> write() 把上面这些字符串从用户内存拷进内核并输出
 *      (走 uaccess 的 copy_from_user, 所以它同时验证了用户页确实映射且带 PTE_USER);
 *   4. 能干净退出 -> banix_exit(0), 退出码 0。
 *
 * 退出码必须是 0: 内核侧 (init_proc.c) 会打印 "init: exited with code 0", 阶段 4
 * 的验收把它当作上述四件事全部成立的汇总结论。所以一旦 abi_version 对不上, 这里
 * 立刻打印原因并 exit(1), 绝不带着错位的 ABI 继续往下跑。
 *
 * 没有 libc: 下面这几个小函数就是本程序全部的"运行时"。
 */

#include <stdint.h>

#include <banix/syscall.h>

#include "lib/syscall.h"

/* stdout / stderr 之外的 fd 内核会回 -BANIX_EBADF (阶段 4 只支持 1 和 2) */
#define STDOUT_FD 1

static uint64_t str_len(const char *s)
{
    uint64_t n = 0;
    while (s[n] != '\0')
        n++;
    return n;
}

/* 把一段 ASCII 写到 stdout。返回值故意忽略: 打印失败也没有更好的办法了。 */
static void out_str(const char *s)
{
    (void)banix_write(STDOUT_FD, s, str_len(s));
}

/* 无符号十进制。自己转是刻意的 —— 用户态没有 libc, 也不该为了打印就引入一份。 */
static void out_u64(uint64_t v)
{
    char     rev[24];   /* 20 位十进制 + 余量 */
    char     buf[24];
    uint64_t i = 0;
    uint64_t j;

    if (v == 0)
        rev[i++] = '0';
    while (v != 0) {
        rev[i++] = (char)('0' + (v % 10u));
        v /= 10u;
    }

    for (j = 0; j < i; j++)
        buf[j] = rev[i - 1 - j];

    (void)banix_write(STDOUT_FD, buf, i);
}

static void out_i64(int64_t v)
{
    if (v < 0) {
        out_str("-");
        /* 避免 INT64_MIN 取负溢出 */
        out_u64((uint64_t)(-(v + 1)) + 1u);
    } else {
        out_u64((uint64_t)v);
    }
}

/*
 * argc/argv/envp 由 user/lib/start.S 按 SysV 进程入口布局从初始栈上取出后传入。
 * 阶段 4 内核摆的是 argc=0 / argv={NULL} / envp={NULL}; 阶段 6 的 SYS_spawn 会
 * 摆真正的 argv, 而本函数不用改。
 */
int main(int argc, char **argv, char **envp)
{
    (void)argc;
    (void)argv;
    (void)envp;

    out_str("hello banix user\n");

    /* ---- ABI 版本协商: 不匹配就明确报错退出, 不继续 ---- */
    const int64_t abi = banix_abi_version();
    if (abi != (int64_t)BANIX_SYSCALL_ABI_VERSION) {
        out_str("abi_version mismatch: got=");
        out_i64(abi);
        out_str(" expected=");
        out_u64((uint64_t)BANIX_SYSCALL_ABI_VERSION);
        out_str("\n");
        banix_exit(1);
    }

    out_str("abi_version=");
    out_u64((uint64_t)abi);
    out_str("\n");

    /* ---- 第二阶段: 系统调用确实回到了我们自己的线程上下文 ---- */
    const int64_t pid = banix_getpid();
    out_str("getpid=");
    out_i64(pid);
    out_str("\n");

    /* ---- 阶段 6: 拉起 shell 执行冒烟脚本 ----
     * spawn 是**阻塞**的, 返回子进程退出码 (与 exit 码同一编码, **不做 POSIX <<8**)。
     * shell 以 `exit 3` 结束, 所以 "init: shell exited with code 3" 就是阶段 6 的
     * 汇总断言点 —— 它同时证明: Ring 3 -> 系统调用 -> VFS 读文件 -> bex 装载 ->
     * 新建地址空间 -> 用户态 shell -> 内建命令与重定向 这一整条链路都通了。
     *
     * 任何负错误码都只打印一行然后继续退出, 绝不在这里卡住系统: spawn 还没落盘时
     * 会返回 -ENOSYS, 那种情况下阶段 4 的验收仍然必须通过。
     */
    {
#ifdef BANIX_INIT_REPL
        /*
         * ---- L2 (用户验收原话): 极小 REPL —— "敲一条命令、看到输出" ----
         *
         * 为什么不用 `bash -i`: 它要真 tty + job control(setpgid/tcsetpgrp/SIGTTIN 面),
         * 成本高且容易"起来了但一敲命令就出问题"。这条都不要:
         *     读一行 -> spawn `bash -c "<那行>"`, 子进程继承 init 的 0/1/2
         *     (vfs_bringup 已给 init 装好 fds=0/1/2) -> 输出直接进控制台 -> 回到提示符。
         * 不需要新造控制台轮子: fd 0 的读会阻塞等键盘/串口 (vfs_console_readable +
         * console_rx 那条线, 见 src/kernel/vfs/fd.c)。
         *
         * 【不回显】Banix 的行规程已经做了键盘回显(fix-tty-echo-immediate 那一族),
         * 这里再 echo 一次会变双字符 —— 所以本循环只收字符, 不打印它们。
         * 【读接口】banix_read() 来自本文件已 include 的 "lib/syscall.h" (与
         * user/cmd/sh_util.h 的 sh_read 是同一个入口), 不另造 IO。
         */
        static char line[256];

        for (;;) {
            long k   = 0;
            int  eof = 0;

            out_str("banix> ");             /* ★ 串口出现这一行 = REPL 起来且控制台可写 */
            while (k < (long)sizeof line - 1) {
                char    c;
                int64_t r = banix_read(0, &c, 1u);

                /*
                 * 【为什么负值不是 EOF】fd 0 是**控制台字符设备**
                 * (vfs_fdtable_init_stdio 给 0/1/2 装的就是 console_inode_get(), 0 号
                 * O_RDONLY; sys_spawn 又用 vfs_fdtable_dup_stdio 把 stdio 复制给 init
                 * —— 两处都在盘上核对过)。console_dev_read 的返回是**三选一**:
                 * 1 字节 / BANIX_EAGAIN(负) / 负错误码, 它**永不返回 0**。
                 * 所以"还没按键"= EAGAIN = 负值, 必须重试 —— 那不是 EOF。
                 * 这里曾经写成 `r <= 0` 就 break, 于是提示符刚打出来就退出
                 * (真机日志正是 `banix> init: exited with code 0`)。
                 * 忙等重试是可行的: console_dev_read 内部先 serial_rx_poll() 轮询 UART,
                 * 单核抢占会让出 CPU, 不会卡死。更省 CPU 的写法是每轮调一次
                 * yield / console_rx_wait_slice 的等价 syscall —— 那需要一个我本轮
                 * 没在盘上核对过的号位名, 故不猜、留作后续。
                 */
                if (r == 1) {
                    if (c == '\r' || c == '\n') break;          /* 回车: 一条命令结束 */
                    if (c >= 0x20 && c < 0x7F) line[k++] = c;   /* 控制字符(退格等)先忽略 */
                    continue;
                }
                if (r < 0) {
                    /*
                     * 【EAGAIN: 还没按键】**不要自旋** —— 空闲时会把 CPU 打满, 拖慢同机
                     * 一切 (用户实测"启动速度特别慢"的一部分就是这里)。
                     * 用**原生** yield 主动让出; 号位来源:
                     *   include/banix/syscall.h:73
                     *   #define BANIX_SYS_sched_yield 5u   ("sched_yield() -> 0; 主动让出 CPU")
                     * **不要用 nanosleep(35)**: 那是 Linux ABI 的号位, 而 init 是原生
                     * int 0x80 程序, 调不到它。原生 ABI 目前没有 sleep 号位, 所以这里是
                     * "让出"而不是"睡" —— 把空闲占用从"死转"降到"可调度"就够了。
                     */
                    (void)banix_syscall6(BANIX_SYS_sched_yield, 0, 0, 0, 0, 0, 0);
                    continue;                                       /* 让出后重试 */
                }
                eof = 1;                                        /* r == 0: 真 EOF */
                break;
            }
            if (eof) break;
            line[k] = '\0';
            if (k == 0) continue;                           /* 空行: 再给一个提示符 */

            {
                static const char *rargv[4];
                int64_t r;

                rargv[0] = "bash"; rargv[1] = "-c"; rargv[2] = line; rargv[3] = NULL;
                r = banix_syscall6(BANIX_SYS_spawn,
                                   (uint64_t)(uintptr_t)"/usr/bin/bash",
                                   (uint64_t)(uintptr_t)rargv, 0, 0, 0, 0);
                if (r < 0) {
                    out_str("spawn failed rc=");
                    out_i64(r);
                    out_str("\n");
                }
            }
        }
#elif defined(BANIX_INIT_BASH)
        /*
         * ---- 用户验收 L1: 磁盘 rootfs 上的**真 bash** (task: "能登录进去敲命令") ----
         *
         * 打开方式与上面那个交互开关**同一机制**, 零构建脚本改动:
         *     $env:BANIX_DIAG = 'BANIX_INIT_BASH'
         *     powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1 -Tag bash
         *
         * /usr/bin/bash 是 build\rootfs.img 里的那个 (readelf -h: ET_DYN/PIE);
         * ext2root 已把盘挂到 /usr, ld.so 与 /etc/ld.so.cache 在 initramfs 夹具里。
         *
         * argv 用 `bash -c 'echo hi'`: 先证明"**bash 真的起来了并执行了命令**"(非交互),
         * 完全不依赖 tty/键盘 —— 那一步留给用户用 -Interactive 亲手敲 (他的原始判据)。
         * 为什么不做成运行期 cmdline 开关: 用户程序拿不到内核 cmdline, 而 init 的
         * envp 由内核传 NULL、初始栈里 argv[0] 也是 NULL (见 src/kernel/init_proc.c
         * 的 "slot[1] = 0"), 所以"运行期"要在内核侧传 argv 才成立 —— 那一步我留给
         * 下一轮做, 本轮先用与既有开关同形的编译期开关, 默认路径一字不动。
         */
        /* 【临时 argv】配合 verbose=1 抓 [pf-novma] 探针。验完改回 "echo hi"。 */
        static const char *bash_argv[] = { "bash", "-c",
            "printf 'int main(){return 0;}\\n' > /tmp/a.c; gcc -c /tmp/a.c -o /tmp/a.o", NULL };
        int64_t brc = banix_syscall6(BANIX_SYS_spawn,
                                     (uint64_t)(uintptr_t)"/usr/bin/bash",
                                     (uint64_t)(uintptr_t)bash_argv, 0, 0, 0, 0);

        if (brc < 0) {
            out_str("init: bash spawn failed, rc=");
            out_i64(brc);
            out_str("\n");
        } else {
            out_str("init: bash exited with code ");
            out_i64(brc);
            out_str("\n");
        }
#else
#ifdef BANIX_INTERACTIVE_SHELL
        /*
         * 交互模式: **不传脚本参数** ⇒ shell 进入交互模式, 从串口读键盘, 打出 `banix$ `.
         *
         * 打开方式(零构建脚本改动 —— build.ps1 的通用诊断钩子会把它加到用户旗标):
         *     $env:BANIX_DIAG = 'BANIX_INTERACTIVE_SHELL'
         *     powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1
         *
         * 【为什么必须 opt-in、而不是直接把默认改成交互】阶段 6 的验收断言是
         * "init: shell exited with code 3" —— 它依赖这一支跑 `/bin/p6-smoke.sh`
         * 并以 `exit 3` 结束。把默认改成交互会让那条断言**再也不成立**,
         * 而症状是"验收少了一行", 不是"启动失败" —— 属于静默改变既有断言含义那类。
         * 所以: 默认保持脚本模式, 交互是显式开关。
         */
        static const char *sh_argv[] = { "shell", NULL };
#else
        static const char *sh_argv[] = { "shell", "/bin/p6-smoke.sh", NULL };
#endif
        int64_t rc = banix_syscall6(BANIX_SYS_spawn,
                                    (uint64_t)(uintptr_t)"/bin/shell.bex",
                                    (uint64_t)(uintptr_t)sh_argv, 0, 0, 0, 0);

        if (rc == (int64_t)BANIX_ENOSYS) {
            /* argv 摆栈已实现, 所以今天 ENOSYS 的**唯一**原因是 envp 非 NULL 被显式
             * 拒绝(内核选择明确拒绝而不是静默忽略)。我们这里传的正是 envp = NULL,
             * 所以这一支理论上不该再被走到 —— 它留着是为了"万一走到了也能说清原因"。
             * 措辞要准确: 说成"SYS_spawn not implemented"会把人指向错的地方查。 */
            out_str("init: shell: spawn ENOSYS (envp unsupported)\n");
        } else if (rc < 0) {
            out_str("init: shell failed, rc=");
            out_i64(rc);
            out_str("\n");
        } else {
            out_str("init: shell exited with code ");
            out_i64(rc);
            out_str("\n");
        }
#endif /* BANIX_INIT_BASH: 未定义时 = 旧 smoke 路径逐字不变 */
    }

    /* 阶段 4 的验收把"退出码 0"当作进入 Ring 3 + 系统调用 + 用户态内存访问
       三件事都正确的汇总结论。 */
    banix_exit(0);
}
