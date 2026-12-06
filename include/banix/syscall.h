#ifndef BANIX_SYSCALL_H
#define BANIX_SYSCALL_H

#include <stdint.h>

/*
 * ============================ Banix 系统调用 ABI ============================
 *
 * 这是**跨边界**的稳定契约 (用户态程序与内核之间的唯一约定)。规则沿用
 * include/banix/ 的既有约定:
 *   - 只允许**追加**; 不得重排、不得复用已废弃的号位;
 *   - 废弃号位保留为**空洞**(gap), 永不回收再利用;
 *   - 任何破坏性变更都必须提升 BANIX_SYSCALL_ABI_VERSION, 并保留旧版本行为
 *     或明确拒绝, 绝不按旧布局去解释新语义。
 *
 * ---------------------------- 调用约定 (x86_64) ----------------------------
 *   入口: int $0x80
 *   号:   %rax
 *   参数: %rdi, %rsi, %rdx, %r10, %r8, %r9   (注意第 4 个是 %r10, 不是 %rcx ——
 *         沿用 Linux 习惯, 因为 %rcx 在 syscall/sysret 路径上被 CPU 占用,
 *         现在虽然走 int 0x80, 也按同一约定定死, 免得将来换 syscall 指令时返工)
 *   返回: %rax。**负值表示错误**, 取值见 include/banix/error.h
 *         (例如 -BANIX_ENOENT)。返回 >= 0 表示成功, 语义随调用而定。
 *
 * 0x80 是**中断门**(DPL=3, type=0xE), 因此进入内核时 IF=0。
 * 注意: 这**不**意味着系统调用不能阻塞 —— 需要睡眠的调用 (例如管道读写、
 * 将来的 wait) 走 wait_event_timeout, 它会自己把 IF 降为 0、置 KT_SLEEPING、
 * 调用 schedule(), 醒来后精确还原, 再正常返回由 iretq 恢复用户 IF。
 *
 * ---------------------------- 号位空间划分 ----------------------------
 *   [1, 255]     Banix 原生系统调用
 *   [256, 511]   预留给将来的 Linux x86_64 ABI 兼容层 (阶段 7+)
 *                —— 由 include/banix/abi.h 的 abi_ops 做号位映射,
 *                   原生代码永远不该直接用这一段。
 *
 * 今天已分配/预留的号位见下面各宏。新增调用一律往后排, 不要插入中间。
 * ==========================================================================
 */

#define BANIX_SYSCALL_ABI_VERSION 5u

/* 号位空间划分 */
#define BANIX_SYS_native_base   1u
#define BANIX_SYS_native_max    255u
#define BANIX_SYS_linux_base    256u    /* 预留: 阶段 7+ 的 Linux ABI 映射 */
#define BANIX_SYS_linux_max     511u

/* ---------------------------- 阶段 4: 最小可用集 ---------------------------- */

/* write(fd, buf, len) -> 写入字节数
 *   阶段 4: 只支持 fd==1 与 fd==2 (串口/控制台)。此外 -> -BANIX_EBADF。
 *   阶段 5 起: **改为走 VFS**(fd 1/2 是控制台字符设备), 于是任意合法 fd 都能写。
 *             **号位保持 1 不变** —— 这是同一个调用, 只是语义被扩展, 不是新调用。
 *   buf 必须是**合法的用户态指针**, 否则 -BANIX_EFAULT (绝不 panic)。
 *   len 上限 4096, 超过 -> -BANIX_EINVAL。 */
#define BANIX_SYS_write         1u

/* exit(code) -> 不返回; 结束当前线程, 退出码 = code & 0xff */
#define BANIX_SYS_exit          2u

/* getpid() -> 当前线程 id (见 sched.h 的 KTHREAD_ID_*) */
#define BANIX_SYS_getpid        3u

/* brk(new_brk) -> 新的 program break
 *   new_brk == 0 时只查询当前 break。
 *   增大: 按页映射并清零; 缩小: **只移动指针, 既不 unmap 也不回收**
 *   (因此用户程序不得假设缩小后的地址能重新分配 —— 阶段 5 的语义,
 *    阶段 6 的 .bex 加载器与用户程序都必须遵守)。
 *   越界/无页可用 -> -BANIX_ENOMEM。 */
#define BANIX_SYS_brk           4u

/* sched_yield() -> 0; 主动让出 CPU */
#define BANIX_SYS_sched_yield   5u

/* kill(tid, sig) -> 0 / -BANIX_ENOENT(无此线程) / -BANIX_EINVAL(信号号非法) */
#define BANIX_SYS_kill          6u

/* abi_version() -> BANIX_SYSCALL_ABI_VERSION (版本协商)
 *   用户态程序启动后应当先调用它, 与自己的期望值比对;
 *   不匹配时应当明确报错退出, 而不是继续用错位的 ABI。 */
#define BANIX_SYS_abi_version   7u

/* 本阶段最后一个已分配号位 (新增调用时同步抬高) */
#define BANIX_SYS_MAX           29u

/* ---------------------------- 阶段 6: 驱动框架 / 进程 ----------------------------
 * 新增调用必须提升 BANIX_SYSCALL_ABI_VERSION (已 2 -> 3)。
 * 一切用户态代码与验收脚本都应从宏取值, 不要硬编码版本号。
 */
#define BANIX_SYS_drv_register 21u    /* (desc_ptr) -> 0
                                       * 用户态驱动把自己的方法表登记进内核; desc 见
                                       * include/banix/driver.h (由 P6-6 拥有, Lead review)。
                                       * 同名重复登记 -> -BANIX_EEXIST; 超过上限 -> -BANIX_ENOSPC。 */
#define BANIX_SYS_drv_call     22u    /* (name, method, arg, out_ptr) -> 驱动返回值
                                       * name 是用户态字符串 (copy_str_from_user);
                                       * method 是方法号; arg/out_ptr 按方法约定解释。
                                       * 名字不存在 -> -BANIX_ENOENT; 方法号越界 -> -BANIX_EINVAL。 */
#define BANIX_SYS_exec         23u    /* (path, argv, envp) -> 出错才返回 (成功不返回)
                                       * 用当前进程的地址空间**替换**为新镜像并重新进入 Ring 3。
                                       * 失败 -> 负错误码, 且**当前进程状态不变**。 */
#define BANIX_SYS_spawn        24u    /* (path, argv, envp) -> **子进程退出码**
                                       * **阻塞**直到子进程结束; 失败 -> 负错误码。
                                       * 子进程 fd 表只继承 0/1/2 (见 vfs.h 的 dup_stdio 契约)。 */
#define BANIX_SYS_waitpid      25u    /* (pid, status_ptr, options) -> 已回收的子 pid, 无子进程 -> -BANIX_ECHILD
                                       * 阶段 6 只支持"等自己 spawn 出来的孩子", 孤儿语义不做。 */
#define BANIX_SYS_dup          26u    /* (oldfd) -> 新的 fd (当前最小的空闲号), oldfd 非法 -> -BANIX_EBADF
                                       * 新 fd 与 oldfd 共享同一个 struct file (引用计数 +1), 偏移也共享。 */
#define BANIX_SYS_dup2         27u    /* (oldfd, newfd) -> newfd
                                       * newfd 已打开则**先关掉它**再指向 oldfd; oldfd == newfd 时直接返回 newfd (不关)。
                                       * 这两个是 shell 的 `>` / `>>` 重定向的硬需求 (把文件 fd 装到 1 号上)。 */

/* ---------------------------- 阶段 7: UNIX 进程模型 ----------------------------
 * 本阶段把 Banix 从"只能 spawn"推进到真正的 UNIX 进程语义。ABI 升到 5。
 *
 * 【退出码编码 —— 有意与 POSIX 不同, 读之前先看这条】
 *   Banix 原生一律把**退出码本身**原样传递: `wait` 的 status、`spawn`/`waitpid` 的
 *   返回值都是裸退出码 (子进程 `exit(7)` -> 父进程拿到 **7**)。
 *   POSIX 的 `status >> 8` 编码**不在这里做** —— 它属于阶段 8+ 的 Linux ABI 层
 *   (include/banix/abi.h 的 abi_ops) 的**映射**职责。
 *   理由: 阶段 6 已用判决性断言把这个原生语义钉死 (build/spawn-it 里的原话:
 *   `cat.bex -> 恰好 1`, 若做了 `<<8` 会得到 256), 改成 `<<8` 会推翻已验收的行为。
 */
#define BANIX_SYS_fork         28u    /* fork() -> 子进程返回 **0**, 父进程返回**子 tid**; 失败负错误码
                                       * 且**不留半个子进程**。
                                       * 语义: 子进程在**父进程的同一调用点**恢复 (rax=0), 不是"从某个入口重新开始"。
                                       * 地址空间: 本阶段用**急拷贝**(父子各持有独立的物理页), 隔离性与
                                       * POSIX 一致; COW 是纯优化, 属于阶段 8+ (见 vspace.h)。
                                       * fd 表: **克隆父的全部 fd**(不是只继承 0/1/2 —— 那是 spawn 的语义),
                                       * 每个 struct file 与 inode 的引用计数各 +1。
                                       * cwd: 引用 +1。 */
#define BANIX_SYS_getppid      29u    /* getppid() -> 父 tid; 无父 (init/boot 线程) -> 0 */

/* 阶段 4 预留过的两个号位。**阶段 7 起 251 转正** (wait 是 fork 的配套), 只剩 250 仍是空洞。
 * selftest 的 abi 模式据此断言: 250 恒 ENOSYS、251 已注册 —— 两个方向的断言都要在。 */
#define BANIX_SYS_exec_elf    250u    /* 保留空洞: 恒 ENOSYS (Linux ELF 入口, 阶段 8+ 的 abi.h) */
#define BANIX_SYS_wait        251u    /* 阶段 7: (status_ptr) -> 被回收的子 tid; 无子进程 -> -BANIX_ECHILD
                                       * **阻塞**直到有子进程退出。status 写回的是**裸退出码**
                                       * (见上面"退出码编码"那段)。
                                       * 回收条件: parent_id == 自己 且已 KT_DEAD。
                                       * 只支持"等自己的任意一个孩子"; 按 pid 选择是 waitpid(25) 的语义。 */

/* ---------------------------- 阶段 5: 文件系统 ----------------------------
 * 语义细节都写在 include/banix/{stat.h,fcntl.h} 与 vfs.h 里; 这里只给签名级说明。
 * 约定: 路径/缓冲区都是**用户态指针**, 内核一律经 copy_*_user 访问, 非法 -> EFAULT。
 */
#define BANIX_SYS_open          8u    /* (path, flags, mode) -> fd
                                       * flags 见 banix/fcntl.h; mode 用于 O_CREAT */
#define BANIX_SYS_read          9u    /* (fd, buf, len) -> 字节数
                                       * **目录 fd**: 每次返回一条 banix_dirent, 读完返回 0 */
/* 10u 是**永久空洞**: 阶段 5 草案里曾把 write 放在这里, 但 write 就是号位 1 本身
 * (只是语义扩展到走 VFS), 所以 10 保留为空洞、不得复用。 */
#define BANIX_SYS_close        11u    /* (fd) -> 0 */
#define BANIX_SYS_stat         12u    /* (path, stat_buf) -> 0; stat_buf 是 struct banix_stat* */
#define BANIX_SYS_fstat        13u    /* (fd, stat_buf) -> 0 */
#define BANIX_SYS_pipe         14u    /* (fd[2]) -> 0; 写 fd[0]=读端, fd[1]=写端 */
#define BANIX_SYS_chdir        15u    /* (path) -> 0 */
#define BANIX_SYS_getcwd       16u    /* (buf, size) -> 写入长度(含 NUL); 缓冲不足 -> EINVAL */
#define BANIX_SYS_lseek        17u    /* (fd, offset, whence) -> 新偏移; 管道上 -> ESPIPE */
#define BANIX_SYS_unlink       18u    /* (path) -> 0; nlink 归零但若仍被打开则延迟删除 */
#define BANIX_SYS_mkdir        19u    /* (path, mode) -> 0 */
#define BANIX_SYS_rmdir        20u    /* (path) -> 0; 非空 -> ENOTEMPTY */

/* ---------------------------- 预留号位 (尚未实现) ----------------------------
 * 只剩 **250 (exec_elf)** 是空洞: 它是阶段 8+ 的 Linux ELF 兼容入口, 内核目前对它
 * 一律返回 -BANIX_ENOSYS。
 *
 * 【不要在这里重复定义号位】250/251 的唯一权威定义在文件上半部分
 * ("阶段 4 预留过的两个号位")。这里以前重复定义过一份, 结果两处说明不一致,
 * 阶段 7 把 251 转正时就得改两个地方 —— 一个号位只能有一个定义点。
 */

/* ---------------------------- 用户态侧的便捷宏 ----------------------------
 * 用户程序不直接写 int $0x80, 而是用 user/lib/syscall.h 的内联包装。
 * 这里只放**调用号**与参数个数, 供包装与内核分派共用, 避免两边各写一份。
 */
#define BANIX_SYSCALL_ARGS_MAX  6u

#endif /* BANIX_SYSCALL_H */
