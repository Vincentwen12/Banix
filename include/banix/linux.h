#ifndef BANIX_LINUX_H
#define BANIX_LINUX_H

#include <stdint.h>

/*
 * ============================ Linux x86-64 ABI 兼容层 (L0) ============================
 *
 * 这是**跨边界**头 (内核 + 将来的用户态工具链共用), 只放"Linux 世界的事实":
 * 号位、errno、用户布局常量。内核侧的用法见 include/kernel/linux.h。
 *
 * 权威清单: docs/linux-abi.md (§1 号位逐号清单、§2 syscall/sysret 入口)。
 * L0 只接 5 个号位 (read/write/getpid/exit/exit_group), 其余一律 -LINUX_ENOSYS。
 *
 * ---------------------------- 与 Banix 原生 ABI 的关系 ----------------------------
 * 原生 ABI (include/banix/syscall.h) 与 int $0x80 路径**完全不动**:
 *   - 号位: 原生 [1,255], Linux 预留 [256,511]。但**真 Linux 二进制发的是裸 Linux 号位**
 *     (rax=0/1/39/60/231...), 所以 Linux 层是一个**独立的裸号位分发器**, 不经过原生表;
 *   - 退出码: 原生层是**裸码** (禁止 <<8); Linux 层若将来做 wait4, 那个 `(code&0xFF)<<8`
 *     只能出现在**映射层**, 绝不许渗回原生层 —— 见 docs/linux-abi.md §1.1 第 3 条。
 * =====================================================================================
 */

/* ---- L0 接的号位 (Linux x86-64) ---- */
#define LINUX_SYS_read        0u
#define LINUX_SYS_write       1u
#define LINUX_SYS_getpid      39u
#define LINUX_SYS_exit        60u
#define LINUX_SYS_exit_group  231u

/*
 * ---- Linux errno (只用得上这几个; 值是 **Linux** 的, 不是 Banix 的) ----
 *
 * **这一点必须写清楚**: `BANIX_E*` 与 Linux 的数值**不一样** ——
 * 例如 BANIX_ENOSYS = -10, 而 Linux ENOSYS = 38; BANIX_EFAULT = -8, Linux EFAULT = 14。
 * (docs/linux-abi.md §1.1 第 2 条说"两边界错误码约定一致 ⇒ 映射层可原样透传负 errno",
 *  那说的是**参考实现 Banana_OS 用 Linux 号**; Banix 自己编号不同。)
 * ⇒ 所以 Linux 层返回的是 `-(int)LINUX_E*`, **绝不**把 BANIX_E* 透传给 Linux 程序:
 *    Linux 程序会按 Linux 数值解释, -10 会被它当成 ECHILD 之类, 而 -38 才是 ENOSYS。
 */
/*
 * ---- Linux errno: **唯一来源就是本头** (L1b 收口) ----
 *
 * 之前 linux_info.h / linux_task.h 各自又定义了一遍 (11 vs 11u, 14 vs 14u ...), 于是
 * 硬化集 (-Werror) 直接编不过 (重复定义), 更糟的是**同一个常量有两个来源**。现在那两个
 * 内核头改为 #include 本头, 不再自带定义。
 *
 * 【为什么是**有符号**的】: 既有调用点用的是 `return -LINUX_EFAULT;` 这种写法 (见
 * src/kernel/linux/linux_info.c 的 14 处)。若宏写成 `14u`, `-LINUX_EFAULT` 先变成巨大的
 * 无符号值再转 long ⇒ 错误码会变成正数。所以这里一律写**无后缀**的有符号字面量;
 * 需要无符号时由调用方自己转换 (linux_syscall.c 用的是 `-(long)LINUX_xxx`, 两种都对)。
 */
#define LINUX_EPERM      1
#define LINUX_ENOENT     2
#define LINUX_EBADF      9
#define LINUX_EAGAIN    11
#define LINUX_ENOMEM    12
#define LINUX_EFAULT    14
#define LINUX_EINVAL    22
#define LINUX_ERANGE    34
#define LINUX_ENOSYS    38
#define LINUX_ETIMEDOUT 110
#define LINUX_EPIPE     32

/* ---- L1b: arch_prctl / futex / set_tid_address / set_robust_list ----
 * 实现见 src/kernel/linux/linux_task.c; per-task 的 fs_base/gs_base 记在 TCB
 * (struct kthread) 里, 由 arch_prctl 写字段、返回用户态前由 arch-cpu 恢复 MSR。
 * 【注】原行有若干字形丢失 (只剩 `?`), 无法逐字复原 —— 这里按**实际内容**重写。 */
#define LINUX_SYS_arch_prctl      158u
#define LINUX_SYS_futex           202u
#define LINUX_SYS_set_tid_address 218u
#define LINUX_SYS_set_robust_list 273u

/* ---- L1a-T2: 内存管理号位 + prot / flags ---- */
#define LINUX_SYS_mmap        9u
#define LINUX_SYS_mprotect   10u
#define LINUX_SYS_munmap     11u

/*
 * ---- L1b-T3: 文件系统号位 ----
 *
 * 实现全在 src/kernel/linux/linux_fs.c, 公开签名在 kernel/linux_fs.h (dispatch 只转发,
 * 不重复声明 —— 上一版在 dispatch 之后写本地 extern, 删掉 extern 就编不过)。
 * 号位沿用 Linux x86_64 的固定编号, 不得重排。
 */
#define LINUX_SYS_open         2u
#define LINUX_SYS_close        3u
#define LINUX_SYS_stat         4u
#define LINUX_SYS_fstat        5u
#define LINUX_SYS_lseek        8u
/*
 * pread64(17)。**ld.so 读共享库的 ELF 头就是用它** —— 真机实测: `openat` 成功打开
 * /lib/x86_64-linux-gnu/libc.so.6 之后, 缺这一号位会让 ld.so 报
 * "cannot read file data: Error 38" (ENOSYS) 并以 127 退出。
 */
#define LINUX_SYS_pread64     17u
#define LINUX_SYS_access      21u
#define LINUX_SYS_readlink    89u
#define LINUX_SYS_openat     257u
#define LINUX_SYS_newfstatat 262u

/*
 * ---- L1b 收尾: brk / writev ----
 *
 * brk(12) 的**状态**在 src/kernel/syscall/syscall.c 里 (per-tid g_brk[] + 惰性 VMA_ANON),
 * 由 exec 经 syscall_set_initial_brk() 喂入 (真机日志里 brk=0x50200000)。本文件**不**
 * 另造一套 break 状态; 接线需要先把那个 static 实现导出成公开入口 (见报告)。
 */
#define LINUX_SYS_brk          12u
#define LINUX_SYS_writev       20u

/* writev 的 iovec 个数上限 (Linux 是 1024; **绝不信任用户传来的值**)。 */
#define LINUX_IOV_MAX        1024u

/*
 * ---- S2-14: 时间/信息号位 ----
 * 实现全在 src/kernel/linux/linux_info.c, 公开签名 + 精确结构布局在 kernel/linux_info.h
 * (dispatch 只转发, 不重复声明)。ld.so/glibc 启动早期就会调 clock_gettime/getrandom/uname,
 * 所以这几个"看起来无关紧要"的号位其实是动态链接能不能起来的一环。
 * 号位沿用 Linux x86_64 的固定编号, 不得重排。
 */
#define LINUX_SYS_nanosleep      35u
#define LINUX_SYS_uname          63u
#define LINUX_SYS_gettimeofday   96u
#define LINUX_SYS_sysinfo        99u
#define LINUX_SYS_clock_gettime 228u
#define LINUX_SYS_getrandom     318u

/*
 * ---- 第一批补号位 (runtime 清单驱动: 13,14,186,234,302,334 里由本层接手的两格) ----
 * glibc/ld.so 起动早期就会调 gettid; tgkill 出现在信号/线程路径。号位沿用 Linux x86_64
 * 固定编号, 不得重排 (与上面各组同一约定)。后续待补: getcwd 79 / chdir 80 / ioctl 16 /
 * readv 19 / madvise 28 / dup 32 / dup2 33 / fcntl 72 / umask 95 / getdents64 217 /
 * prlimit64 302 —— 它们**尚未登记**到这里, 补实现时先加宏再加 case。
 */
#define LINUX_SYS_gettid       186u
#define LINUX_SYS_tgkill       234u

/*
 * ---- 第二批: 无跨界依赖的"值类 / 0-stub"号位 (照 BananaOS-Axion 的注册表补) ----
 * 这些号位的语义由 Linux 定死, 且**不需要** mm/signal/vfs 侧配合, 所以先补;
 * 需要 fd 表 / dentry 遍历 / 等待队列的号位 (ioctl 16 / readv 19 / dup 32 / dup2 33 /
 * fcntl 72 / getcwd 79 / chdir 80 / umask 95 / getdents64 217 / select 23 / pselect6 270 /
 * 信号三号位 / 进程四件套) 另批处理 —— 一次一批, 每批附单文件 -Werror 证据。
 * 号位沿用 Linux x86_64 固定编号, 不得重排。
 */
#define LINUX_SYS_madvise       28u
#define LINUX_SYS_getuid       102u
#define LINUX_SYS_getgid       104u
#define LINUX_SYS_geteuid      107u
#define LINUX_SYS_getegid      108u
#define LINUX_SYS_getppid      110u
#define LINUX_SYS_mlock2       325u

/*
 * ---- 进程四件套 (S3, 2026-10-06) ----
 *
 * 原生 ABI **已经有**等价机制, 所以 Linux 侧只做适配, 不新造第二套:
 *     BANIX_SYS_fork     28u   fork() -> 子进程返 0, 父进程返子 tid
 *     BANIX_SYS_waitpid  25u   (pid, status_ptr, options) -> 已回收的子 pid
 *     BANIX_SYS_wait    251u   (status_ptr) -> 被回收的子 tid (等自己的任意孩子)
 *     BANIX_SYS_exec     23u   (path, argv, envp) -> 出错才返回
 *
 * ⚠️ 关键约束 (已核实, 不是推测): Linux 的 syscall 帧与原生 int $0x80 帧**布局不兼容**:
 *     Linux  linux_user_ctx : rax@0 rdi@8 rsi@16 rdx@24 r10@32 r8@40 r9@48
 *                             r11@56 rcx@64 rbx@72 rbp@80 r12@88 r13@96 r14@104
 *                             r15@112 rsp@120
 *     原生   struct regs    : r15..r8 @0..56, rbp@64 rdi@72 rsi@80 rdx@88
 *                             rcx@96 rbx@104 rax@112, vector/error_code,
 *                             rip@136 cs@144 rflags@152, **rsp@160 ss@168**
 *                             (后两字**不在** struct regs 里; 合计 176 字节,
 *                              见 arch/x86_64/user_entry.S:77-84 的成文约定)
 * ⇒ 把 &linux_user_ctx 直接当 struct regs* 传进去会让**子进程跳到错误的 RIP**。
 *   必须在 Linux 侧**显式翻译**成一个 176 字节的帧 (struct regs + rsp + ss),
 *   并注意 syscall 的两条副作用: **rip 来自 rcx, rflags 来自 r11**。
 */
#define LINUX_SYS_clone        56u
#define LINUX_SYS_fork         57u
#define LINUX_SYS_vfork        58u
#define LINUX_SYS_wait4        61u

/*
 * ---- 管道 (2026-10-07) ----
 * 真机读数: `ls / | head -2` →
 *     bash: pipe error: Function not implemented
 * ⇒ bash 走的是 pipe2, 而这一层两个号位都没有 ⇒ 整条管道不通
 * (dup2 早就有了, 缺的只是"造出一对 pipe 端")。
 * 内核侧**已经有** src/kernel/fs/pipe.c 的 pipe_create(&r,&w) ⇒ 本层只做适配。
 */
#define LINUX_SYS_pipe         22u
#define LINUX_SYS_pipe2       293u

/*
 * ---- 第三批 (B5): 阻塞等 fd0 的两个号位 ----
 * 参考实现注释点名: bash 的 readline 用 pselect6 等 stdin(fd 0), 拿不到可读就认为 tty
 * 失败、打完提示符立刻退出。所以这两个号位是"bash/python 能否进入交互"的硬阻塞项。
 * 号位沿用 Linux x86_64 固定编号 (select=23, pselect6=270), 不得重排。
 */
#define LINUX_SYS_select        23u
#define LINUX_SYS_pselect6     270u

/*
 * ---- 第四批 (最高优先): 信号"查询/存放/回填" 三号位 ----
 * 真机证据: ldsoecho 从 SIGSEGV(139) 推到 SIGABRT(134), 而 ENOSYS 清单里正好剩 13/14;
 * glibc 启动期必碰它们, 拿 ENOSYS 会走进异常分支。本批**只做查询/存放/回填**,
 * 投递 (rt_sigreturn 15) 留到信号线接上之后。
 * how 的取值与两个不可捕获信号按 Linux 语义固定, 不得改动。
 */
#define LINUX_SYS_rt_sigaction       13u
#define LINUX_SYS_rt_sigprocmask     14u
#define LINUX_SYS_rt_sigreturn       15u

#define LINUX_SIG_BLOCK              0u
#define LINUX_SIG_UNBLOCK            1u
#define LINUX_SIG_SETMASK            2u
#define LINUX_SIGKILL                9u
#define LINUX_SIGSTOP               19u
#define LINUX_NSIG                  64u

/*
 * ---- 第五批 (让 bash 能干活的第一批: 全部"转调"既有 vfs 接口, 不自造) ----
 * dup/dup2/fcntl 是 bash 重定向与管道的基础; getcwd/chdir 是 cd 与提示符的基础。
 * 对应接口 (include/kernel/vfs.h): vfs_dup :329 / vfs_dup2 :330 / vfs_fcntl :289 /
 * vfs_getcwd :338 / vfs_chdir :337。
 * 号位沿用 Linux x86_64 固定编号, 不得重排。
 */
#define LINUX_SYS_dup                32u
#define LINUX_SYS_dup2               33u
#define LINUX_SYS_fcntl              72u
#define LINUX_SYS_getcwd             79u
#define LINUX_SYS_chdir              80u

/*
 * ---- 第六批: ioctl 16 (bash 初始化终端的必调项) ----
 * bash 先 TCGETS 探终端、TIOCGWINSZ 取窗口大小; 未知 request 必须回 -ENOTTY(25) ——
 * 回 ENOSYS 与 ENOTTY 语义不同, glibc 会据此误判"这不是那个设备"。
 */
#define LINUX_SYS_ioctl              16u

/* errno: Linux 的 ENOTTY = 25 (本文件是 LINUX_E* 的单一来源, 值必须用 Linux 的) */
#define LINUX_ENOTTY                 25

#define LINUX_TIOCGWINSZ        0x5413u
#define LINUX_TCGETS            0x5401u
#define LINUX_TCSETS            0x5402u
#define LINUX_TCSETSW           0x5403u
#define LINUX_TCSETSF           0x5404u
#define LINUX_FIONREAD          0x541Bu
#define LINUX_FIONBIO           0x5421u   /* ioctl(fd, FIONBIO, int*): 非 0 = 非阻塞 */

/* termios 位值 (Linux x86-64 布局: 4×u32 iflag/oflag/cflag/lflag + c_line 1B + c_cc[19] = 36B) */
#define LINUX_ICRNL             0x0100u   /* c_iflag: CR -> NL */
#define LINUX_OPOST             0x0001u   /* c_oflag: 输出后处理 */
#define LINUX_ISIG              0x0001u   /* c_lflag: 产生信号 (^C 等) */
#define LINUX_ICANON            0x0002u   /* c_lflag: 规范模式 (行缓冲) */
#define LINUX_ECHO              0x0008u   /* c_lflag: 回显 */

/*
 * ---- 第七批: getdents64 217 (bash/ls/glob 的头号依赖) ----
 * 走既有语义 (Lead 裁定, 不跨界): vfs.h:122-123 规定"目录 fd 用 f->offset 当条目序号,
 * 填一条 banix_dirent, f->offset++" ⇒ 循环 vfs_read(fd, &kd, sizeof kd) 即可, 不新增
 * vfs 访问器。盘上的 banix_dirent (include/banix/stat.h:78-85) 字段是
 * {d_ino, d_type(BANIX_S_IF*), d_reclen, d_namlen, reserved, d_name[256]} —— 与 Linux 的
 * linux_dirent64 **不是同一个结构** ⇒ 这里做一层映射 (见 case 里的注释)。
 */
#define LINUX_SYS_getdents64        217u

#define LINUX_DT_UNKNOWN             0u
#define LINUX_DT_FIFO                1u
#define LINUX_DT_CHR                 2u
#define LINUX_DT_DIR                 4u
#define LINUX_DT_REG                 8u
#define LINUX_DT_LNK                10u

/*
 * ---- 第八批 (P0): execve 59 (bash 外部命令的唯一硬阻塞) + getpgrp 111 ----
 * 真机证据: `bash: line 1: /usr/bin/ls: Function not implemented` + `nr=59 ENOSYS`
 * + `sys_spawn: tid=3 exited with 126` (found-but-not-executable)。
 * execve 的做法是**转发给原生 sys_exec** (src/kernel/exec/proc.c:859) —— 它正是"用新映像
 * 替换**当前**进程、成功不返回" (末尾 user_enter, :1112), 所以 bash 的 exec-without-fork
 * 能被正确支持, 不需要第二套 exec。sys_exec 的原型在 linux_syscall.c 里做局部 extern
 * (与 sched_signal_send 同一先例), 不往这个 ABI 常量头里塞内核内部符号。
 */
#define LINUX_SYS_execve             59u
#define LINUX_SYS_getpgrp           111u

/*
 * ---- 第九批: socket 号位 (阶段 9, 第 4 层) ----
 *
 * 目标: 让 guest 里的真实程序 (wget/pip/python) 能联网。这些号位把
 * src/kernel/net/socket.c 的 socket 对象接到 Linux ABI 上。
 *
 * x86-64 的固定编号 (不得重排):
 *   41 socket  42 connect  43 accept   44 sendto  45 recvfrom  46 sendmsg
 *   47 recvmsg 48 shutdown 49 bind     50 listen  51 getsockname
 *   52 getpeername 53 socketpair 54 setsockopt 55 getsockopt
 *   288 accept4  299 recvmmsg 307 sendmmsg
 *
 * **send/recv 不是独立号位** (x86-64 没有): glibc 的 send()/recv() 分别落到
 * sendto/recvfrom (地址为 NULL)。所以实现 sendto/recvfrom 就等于实现了 send/recv。
 *
 * 只做客户端主动打开: listen/accept/accept4/socketpair -> EOPNOTSUPP;
 * sendmsg/recvmsg -> 暂 ENOSYS (glibc 的 send/recv 不走它们)。
 */
#define LINUX_SYS_socket        41u
#define LINUX_SYS_connect       42u
#define LINUX_SYS_accept        43u
#define LINUX_SYS_sendto        44u
#define LINUX_SYS_recvfrom      45u
#define LINUX_SYS_sendmsg       46u
#define LINUX_SYS_recvmsg       47u
#define LINUX_SYS_shutdown      48u
#define LINUX_SYS_bind          49u
#define LINUX_SYS_listen        50u
#define LINUX_SYS_getsockname   51u
#define LINUX_SYS_getpeername   52u
#define LINUX_SYS_socketpair    53u
#define LINUX_SYS_setsockopt    54u
#define LINUX_SYS_getsockopt    55u
#define LINUX_SYS_accept4      288u

/* socket() 的 type (含标志位; 低 4 位是基础类型) */
#define LINUX_SOCK_STREAM    1
#define LINUX_SOCK_DGRAM     2
#define LINUX_SOCK_NONBLOCK  0x800
#define LINUX_SOCK_CLOEXEC   0x80000

/* shutdown() 的 how */
#define LINUX_SHUT_RD   0
#define LINUX_SHUT_WR   1
#define LINUX_SHUT_RDWR 2

/* setsockopt level / optname (接受并忽略) */
#define LINUX_SOL_SOCKET    1
#define LINUX_SO_REUSEADDR  2
#define LINUX_SO_ERROR      4
#define LINUX_SO_KEEPALIVE  9
#define LINUX_SO_RCVBUF     8
#define LINUX_SO_SNDBUF     7
#define LINUX_IPPROTO_TCP   6
#define LINUX_TCP_NODELAY   1

/* poll/ppoll (7/271): 只用得到这几个事件位 */
#define LINUX_SYS_poll       7u
#define LINUX_SYS_ppoll    271u
#define LINUX_POLLIN   0x001
#define LINUX_POLLOUT  0x004
#define LINUX_POLLERR  0x008
#define LINUX_POLLHUP  0x010
#define LINUX_POLLNVAL 0x020

/* 用户态 struct sockaddr_in (16 字节, 线格式大端) */
#define LINUX_AF_INET 2

/* socket 相关 errno (Linux 数值; 与上面 BANIX_E* 不同) */
#define LINUX_EMFILE         24
#define LINUX_ENFILE         23
#define LINUX_EMSGSIZE       90
#define LINUX_EPROTONOSUPPORT 93
#define LINUX_ESOCKTNOSUPPORT 94
#define LINUX_EOPNOTSUPP     95
#define LINUX_EAFNOSUPPORT   97
#define LINUX_EADDRINUSE     98
#define LINUX_ENETUNREACH   101
#define LINUX_ECONNRESET    104
#define LINUX_ENOBUFS       105
#define LINUX_EISCONN       106
#define LINUX_ENOTCONN      107
#define LINUX_ECONNREFUSED  111
#define LINUX_EHOSTUNREACH  113
#define LINUX_EALREADY      114
#define LINUX_EINPROGRESS   115

/* prot: mmap 第 3 参 / mprotect 第 3 参 */
#define LINUX_PROT_NONE   0x0u
#define LINUX_PROT_READ   0x1u
#define LINUX_PROT_WRITE  0x2u
#define LINUX_PROT_EXEC   0x4u

/* flags: mmap 第 4 参。只列 L1a 用得到的, 其余按"不支持"处理 (返回 -ENOSYS, 不 panic) */
#define LINUX_MAP_SHARED     0x01u
#define LINUX_MAP_PRIVATE    0x02u
#define LINUX_MAP_FIXED      0x10u
#define LINUX_MAP_ANONYMOUS  0x20u
#define LINUX_MAP_ANON       LINUX_MAP_ANONYMOUS

/* mmap 失败返回的是 MAP_FAILED (=(void*)-1), 不是 NULL */
#define LINUX_MAP_FAILED     ((uint64_t)-1)

/* 追加的 errno (Linux 数值; 与 BANIX_E* 不同 —— 见文件头)。
 * LINUX_ENOMEM **已并入文件前面的唯一 errno 块** (L1b 收口: 同一常量只能有一处定义,
 * 否则硬化集 -Werror 会因重复定义编不过)。这里只留 EACCES。 */
#define LINUX_EACCES  13u

/*
 * ---- 用户布局常量 ----
 * 静态非 PIE 的 Linux 二进制通常链接在 0x400000 —— **正好等于 Banix 的用户基址**
 * (include/kernel/vspace.h 的 VSPACE_IMAGE_BASE), 所以现有的 ELF 装载器今天就能装它,
 * L0 唯一缺的就是 syscall 入口本身 (docs/linux-abi.md §2 的结论)。
 * 栈顶沿用 Banix 的 VSPACE_STACK_TOP, 这里不另立一套, 免得两个布局漂移。
 */
#define LINUX_IMAGE_BASE 0x400000ull

#endif /* BANIX_LINUX_H */
