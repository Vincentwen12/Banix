#ifndef BANIX_USER_LIB_SYSCALL_H
#define BANIX_USER_LIB_SYSCALL_H

/*
 * Banix 用户态系统调用包装 (阶段 4)。
 *
 * 调用约定与 include/banix/syscall.h 完全一致 (那份头是唯一的契约来源):
 *   入口: int $0x80
 *   号:   %rax
 *   参数: %rdi, %rsi, %rdx, %r10, %r8, %r9     (第 4 个是 %r10, 不是 %rcx)
 *   返回: %rax, **负值 = 错误** (取值见 include/banix/error.h)
 *
 * 这里**不设 errno**: 内核返回什么就原样返回什么, 由调用方自己判负。
 * 用户态没有线程局部存储, errno 那套约定在这里只会引入额外的失败模式。
 *
 * 号位宏直接从 <banix/syscall.h> 取, 不在用户态再抄一份 —— 抄一份就等于
 * 免费制造一次"两边号位漂移"的机会。
 */

#include <stddef.h>
#include <stdint.h>

#include <banix/error.h>
#include <banix/stat.h>
#include <banix/syscall.h>

/*
 * user/lib/start.S 里用 `.equ SYS_exit, 2` 硬编码了 exit 号 (那个文件不能用
 * C 头文件: 它被 -x assembler-with-cpp 预处理, 而 <banix/syscall.h> 会拉进
 * <stdint.h> 的 typedef, GAS 解析不了)。下面这条静态断言把两个数字钉在一起:
 * 谁改了 BANIX_SYS_exit, 这里立刻编译失败, 而不是等到 QEMU 里 exit 变成别的调用。
 */
_Static_assert(BANIX_SYS_exit == 2, "user/lib/start.S hardcodes .equ SYS_exit, 2");

/* 通用 6 参数入口。所有具名包装都走它。 */
static inline int64_t banix_syscall6(uint64_t nr,
                                     uint64_t a1, uint64_t a2, uint64_t a3,
                                     uint64_t a4, uint64_t a5, uint64_t a6)
{
    /* %r10 / %r8 / %r9 没有 GCC 的常用约束字母, 所以用"固定寄存器变量"钉住。 */
    register uint64_t r10 __asm__("r10") = a4;
    register uint64_t r8  __asm__("r8")  = a5;
    register uint64_t r9  __asm__("r9")  = a6;

    int64_t ret;

    __asm__ volatile ("int $0x80"
                      : "=a"(ret)
                      : "a"(nr), "D"(a1), "S"(a2), "d"(a3),
                        "r"(r10), "r"(r8), "r"(r9)
                      : "rcx", "r11", "memory");

    return ret;
}

/* ------------------------------- 阶段 4 已实现的调用 ------------------------------- */

/* write(fd, buf, len) -> 写入字节数 / -BANIX_EBADF / -BANIX_EFAULT / -BANIX_EINVAL */
static inline int64_t banix_write(int fd, const void *buf, uint64_t len)
{
    return banix_syscall6(BANIX_SYS_write,
                          (uint64_t)(int64_t)fd,
                          (uint64_t)(uintptr_t)buf,
                          len, 0, 0, 0);
}

/* exit(code) -> 不返回 (内核结束当前线程; 退出码 = code & 0xff) */
static inline __attribute__((noreturn)) void banix_exit(int code)
{
    (void)banix_syscall6(BANIX_SYS_exit, (uint64_t)(int64_t)code, 0, 0, 0, 0, 0);
    /* 内核保证 exit 不返回; 真回来了就是内核契约被破坏了。 */
    __builtin_unreachable();
}

/* getpid() -> 当前线程 id (见 sched.h 的 KTHREAD_ID_*) */
static inline int64_t banix_getpid(void)
{
    return banix_syscall6(BANIX_SYS_getpid, 0, 0, 0, 0, 0, 0);
}

/* ---------------------------- 阶段 7: UNIX 进程模型 ----------------------------
 * 这三条是 POSIX 语义的直接对应物 (号位见 banix/syscall.h, ABI=5)。
 */

/* fork() -> 子进程返回 **0**, 父进程返回**子 tid**; 失败返回负错误码。
 * 子进程在**同一调用点**继续执行 (不是从程序入口重来), 且父子地址空间、fd 表
 * 都是独立的副本。 */
static inline int64_t banix_fork(void)
{
    return banix_syscall6(BANIX_SYS_fork, 0, 0, 0, 0, 0, 0);
}

/* wait(status) -> 被回收的子 tid; 无子进程 -> -BANIX_ECHILD。
 * **阻塞**直到有子进程退出。status 写回的是**裸退出码** (Banix 原生约定, 不做
 * POSIX 的 `<<8` —— 见 banix/syscall.h 顶部说明)。status 可以为 NULL。 */
static inline int64_t banix_wait(int *status)
{
    return banix_syscall6(BANIX_SYS_wait, (uint64_t)(uintptr_t)status, 0, 0, 0, 0, 0);
}

/* getppid() -> 父 tid; 无父 (init / boot 线程) -> 0 */
static inline int64_t banix_getppid(void)
{
    return banix_syscall6(BANIX_SYS_getppid, 0, 0, 0, 0, 0, 0);
}

/* brk(new_brk) -> 新的 program break; new_brk == 0 只查询 */
static inline int64_t banix_brk(void *new_brk)
{
    return banix_syscall6(BANIX_SYS_brk, (uint64_t)(uintptr_t)new_brk, 0, 0, 0, 0, 0);
}

/* sched_yield() -> 0 */
static inline int64_t banix_sched_yield(void)
{
    return banix_syscall6(BANIX_SYS_sched_yield, 0, 0, 0, 0, 0, 0);
}

/* kill(tid, sig) -> 0 / -BANIX_ENOENT / -BANIX_EINVAL */
static inline int64_t banix_kill(int64_t tid, int sig)
{
    return banix_syscall6(BANIX_SYS_kill,
                          (uint64_t)tid, (uint64_t)(int64_t)sig, 0, 0, 0, 0);
}

/* abi_version() -> BANIX_SYSCALL_ABI_VERSION */
static inline int64_t banix_abi_version(void)
{
    return banix_syscall6(BANIX_SYS_abi_version, 0, 0, 0, 0, 0, 0);
}

/* ------------------------------- 阶段 5: 文件系统 -------------------------------
 * 号位与语义见 <banix/syscall.h>; 结构体见 <banix/stat.h>, 标志见 <banix/fcntl.h>。
 * 路径与缓冲区都是**用户态指针**, 内核统一走 copy_*_user: 非法指针 -> -BANIX_EFAULT,
 * 绝不会因此 panic。
 *
 * 错误一律是**负值**, 而且直接用 <banix/error.h> 的 banix_strerror(负值) 就能拿到
 * 符号名 (它按负值比较, 所以 banix_strerror((int)ret) 正好吃系统调用的返回值)。
 */

/* open(path, flags, mode) -> fd; 失败 -BANIX_ENOENT / -BANIX_EACCES / -BANIX_EISDIR /
 *   -BANIX_EEXIST / -BANIX_EMFILE / -BANIX_EFAULT ...
 *   flags 取 BANIX_O_*; mode 只在带 O_CREAT 时有意义。 */
static inline int64_t banix_open(const char *path, int flags, uint64_t mode)
{
    return banix_syscall6(BANIX_SYS_open,
                          (uint64_t)(uintptr_t)path,
                          (uint64_t)(int64_t)flags,
                          mode, 0, 0, 0);
}

/* read(fd, buf, len) -> 读到的字节数; 0 = EOF; 负值 = 错误
 *
 * **目录 fd 的约定 (include/banix/stat.h 冻结)**: 每次 read 返回**恰好一条**
 * struct banix_dirent, 读完返回 0。所以目录遍历的结束条件是 "n == 0",
 * **不要**写成 "n < sizeof(struct banix_dirent)" —— 那会把正常的一条记录当成短读。 */
static inline int64_t banix_read(int fd, void *buf, uint64_t len)
{
    return banix_syscall6(BANIX_SYS_read,
                          (uint64_t)(int64_t)fd,
                          (uint64_t)(uintptr_t)buf,
                          len, 0, 0, 0);
}

/* close(fd) -> 0 / -BANIX_EBADF */
static inline int64_t banix_close(int fd)
{
    return banix_syscall6(BANIX_SYS_close, (uint64_t)(int64_t)fd, 0, 0, 0, 0, 0);
}

/* stat(path, st) -> 0 / -BANIX_ENOENT / -BANIX_ENOTDIR / -BANIX_EFAULT
 *   st 是 struct banix_stat*, 字段布局见 <banix/stat.h> (顺序已冻结)。 */
static inline int64_t banix_stat(const char *path, struct banix_stat *st)
{
    return banix_syscall6(BANIX_SYS_stat,
                          (uint64_t)(uintptr_t)path,
                          (uint64_t)(uintptr_t)st, 0, 0, 0, 0);
}

/* fstat(fd, st) -> 0 / -BANIX_EBADF / -BANIX_EFAULT */
static inline int64_t banix_fstat(int fd, struct banix_stat *st)
{
    return banix_syscall6(BANIX_SYS_fstat,
                          (uint64_t)(int64_t)fd,
                          (uint64_t)(uintptr_t)st, 0, 0, 0, 0);
}

/* pipe(fds) -> 0; fds[0] = 读端, fds[1] = 写端; 失败 -BANIX_EMFILE / -BANIX_EFAULT */
static inline int64_t banix_pipe(int fds[2])
{
    return banix_syscall6(BANIX_SYS_pipe, (uint64_t)(uintptr_t)fds, 0, 0, 0, 0, 0);
}

/* chdir(path) -> 0 / -BANIX_ENOENT / -BANIX_ENOTDIR */
static inline int64_t banix_chdir(const char *path)
{
    return banix_syscall6(BANIX_SYS_chdir, (uint64_t)(uintptr_t)path, 0, 0, 0, 0, 0);
}

/* getcwd(buf, size) -> 写入长度(**含结尾 NUL**); 缓冲不足 -> -BANIX_EINVAL */
static inline int64_t banix_getcwd(char *buf, uint64_t size)
{
    return banix_syscall6(BANIX_SYS_getcwd,
                          (uint64_t)(uintptr_t)buf, size, 0, 0, 0, 0);
}

/* lseek(fd, offset, whence) -> 新偏移; whence 取 BANIX_SEEK_SET/CUR/END;
 *   在管道/字符设备上 -> -BANIX_ESPIPE */
static inline int64_t banix_lseek(int fd, int64_t offset, int whence)
{
    return banix_syscall6(BANIX_SYS_lseek,
                          (uint64_t)(int64_t)fd,
                          (uint64_t)offset,
                          (uint64_t)(int64_t)whence, 0, 0, 0);
}

/* unlink(path) -> 0; nlink 归零, 但若仍被打开则延迟到最后一个 close */
static inline int64_t banix_unlink(const char *path)
{
    return banix_syscall6(BANIX_SYS_unlink, (uint64_t)(uintptr_t)path, 0, 0, 0, 0, 0);
}

/* mkdir(path, mode) -> 0 / -BANIX_EEXIST / -BANIX_ENOENT */
static inline int64_t banix_mkdir(const char *path, uint64_t mode)
{
    return banix_syscall6(BANIX_SYS_mkdir,
                          (uint64_t)(uintptr_t)path, mode, 0, 0, 0, 0);
}

/* rmdir(path) -> 0 / -BANIX_ENOTEMPTY / -BANIX_ENOTDIR */
static inline int64_t banix_rmdir(const char *path)
{
    return banix_syscall6(BANIX_SYS_rmdir, (uint64_t)(uintptr_t)path, 0, 0, 0, 0, 0);
}

#endif /* BANIX_USER_LIB_SYSCALL_H */
