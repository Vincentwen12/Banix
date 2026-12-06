#ifndef BANIX_USER_CMD_SH_UTIL_H
#define BANIX_USER_CMD_SH_UTIL_H

/*
 * Banix — shell 的公共小工具 (阶段 6)。
 *
 * 这里放两样东西:
 *   1. 无 libc 的字符串小工具 (static inline, 不外泄符号);
 *   2. **shell 唯一的系统调用出口** (sh_write / sh_open / sh_spawn / ...)。
 *
 * 为什么要有第 2 层: shell.c 只调用 sh_*, 绝不直接调用 banix_* —— 于是宿主机
 * 单元测试只要提供一组**强定义**就能把 main() 真正跑起来 (假文件系统 / 假 spawn
 * 返回值 / 捕获 stdout), 不需要真的进内核。做法与内核侧 serial_rx.c/pci.c 的
 * weak 低层钩子完全一致。
 *
 * 宿主机测试的用法:
 *     #define SH_UTIL_SYSCALL_DECL_ONLY 1
 *     #include "cmd/sh_util.h"        // 只拿走原型
 *     // 然后自己定义 sh_write / sh_open / ... 的强符号
 * 不定义那个宏时, 本头文件给出 weak 的真实实现 (串口/文件系统经由 int $0x80)。
 */

#include <stddef.h>
#include <stdint.h>

#include <banix/error.h>
#include <banix/fcntl.h>
#include <banix/stat.h>
#include <banix/syscall.h>

#include "../lib/syscall.h"

/* ========================================================================== */
/* 1. 字符串小工具 (无 libc)                                                   */
/* ========================================================================== */

static inline uint64_t sh_strlen(const char *s)
{
    uint64_t n = 0;
    while (s[n] != '\0')
        n++;
    return n;
}

/* 相等返回 1。 */
static inline int sh_streq(const char *a, const char *b)
{
    while (*a != '\0' && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

/* 长度 n 内的前缀比较 (n 为 0 视为相等)。 */
static inline int sh_strneq(const char *a, const char *b, uint64_t n)
{
    for (uint64_t i = 0; i < n; i++) {
        if (a[i] != b[i])
            return 0;
        if (a[i] == '\0')
            return 1;
    }
    return 1;
}

static inline int sh_is_space(char c)
{
    return c == ' ' || c == '\t';
}

static inline int sh_has_char(const char *s, char c)
{
    while (*s != '\0') {
        if (*s == c)
            return 1;
        s++;
    }
    return 0;
}

static inline int sh_ends_with(const char *s, const char *suffix)
{
    const uint64_t ls = sh_strlen(s);
    const uint64_t lf = sh_strlen(suffix);

    if (lf > ls)
        return 0;

    return sh_streq(s + (ls - lf), suffix);
}

/* 拷贝到 dst (永远 NUL 结尾)。返回 1 = 完整拷下, 0 = 截断。 */
static inline int sh_copy(char *dst, uint64_t cap, const char *src)
{
    uint64_t i = 0;

    if (cap == 0u)
        return 0;

    while (i + 1u < cap && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';

    return src[i] == '\0';
}

/* dst = a + b + c (任一段可为 NULL)。返回 1 = 装下。 */
static inline int sh_build_path(char *dst, uint64_t cap,
                                const char *a, const char *b, const char *c)
{
    const char *parts[3];
    uint64_t    i = 0;

    if (cap == 0u)
        return 0;

    parts[0] = a;
    parts[1] = b;
    parts[2] = c;

    for (int k = 0; k < 3; k++) {
        const char *s = parts[k];
        if (s == NULL)
            continue;
        while (*s != '\0') {
            if (i + 1u >= cap) {
                dst[cap - 1u] = '\0';
                return 0;
            }
            dst[i++] = *s++;
        }
    }

    dst[i] = '\0';
    return 1;
}

/* ========================================================================== */
/* 2. 系统调用唯一出口                                                         */
/* ========================================================================== */

int64_t sh_write(int fd, const void *buf, uint64_t len);
int64_t sh_open(const char *path, int flags, uint64_t mode);
int64_t sh_read(int fd, void *buf, uint64_t len);
int64_t sh_close(int fd);
int64_t sh_chdir(const char *path);
int64_t sh_getcwd(char *buf, uint64_t size);
int64_t sh_stat(const char *path, struct banix_stat *st);
/*
 * spawn(path, argv, envp) -> **子进程退出码** (阻塞); 失败 -> 负错误码。
 * argv 传 NULL 表示"不给参数" —— 阶段 6 的 SYS_spawn 可能先只支持这种形式,
 * 所以 shell 侧做了可降级重试 (见 shell.c 的 run_external)。
 */
int64_t sh_spawn(const char *path, char *const argv[], char *const envp[]);
int64_t sh_dup(int oldfd);
int64_t sh_dup2(int oldfd, int newfd);
int64_t sh_sched_yield(void);
__attribute__((noreturn)) void sh_exit(int code);

#ifndef SH_UTIL_SYSCALL_DECL_ONLY

/* ---- 真实实现 (weak: 宿主机测试用强定义整体替换) ---- */

__attribute__((weak)) int64_t sh_write(int fd, const void *buf, uint64_t len)
{
    return banix_write(fd, buf, len);
}

__attribute__((weak)) int64_t sh_open(const char *path, int flags, uint64_t mode)
{
    return banix_open(path, flags, mode);
}

__attribute__((weak)) int64_t sh_read(int fd, void *buf, uint64_t len)
{
    return banix_read(fd, buf, len);
}

__attribute__((weak)) int64_t sh_close(int fd)
{
    return banix_close(fd);
}

__attribute__((weak)) int64_t sh_chdir(const char *path)
{
    return banix_chdir(path);
}

__attribute__((weak)) int64_t sh_getcwd(char *buf, uint64_t size)
{
    return banix_getcwd(buf, size);
}

__attribute__((weak)) int64_t sh_stat(const char *path, struct banix_stat *st)
{
    return banix_stat(path, st);
}

/*
 * spawn / dup / dup2 的具名包装目前还不在 user/lib/syscall.h 里 (那里只有阶段 4/5
 * 的调用), 而本文件不在我这次的写盘范围内, 所以这里直接用通用入口 banix_syscall6
 * 按 <banix/syscall.h> 冻结的号位调用。号位从宏取, 不写死数字。
 */
__attribute__((weak)) int64_t sh_spawn(const char *path, char *const argv[], char *const envp[])
{
    return banix_syscall6(BANIX_SYS_spawn,
                          (uint64_t)(uintptr_t)path,
                          (uint64_t)(uintptr_t)argv,
                          (uint64_t)(uintptr_t)envp,
                          0, 0, 0);
}

__attribute__((weak)) int64_t sh_dup(int oldfd)
{
    return banix_syscall6(BANIX_SYS_dup, (uint64_t)(int64_t)oldfd, 0, 0, 0, 0, 0);
}

__attribute__((weak)) int64_t sh_dup2(int oldfd, int newfd)
{
    return banix_syscall6(BANIX_SYS_dup2,
                          (uint64_t)(int64_t)oldfd,
                          (uint64_t)(int64_t)newfd,
                          0, 0, 0, 0);
}

__attribute__((weak)) int64_t sh_sched_yield(void)
{
    return banix_sched_yield();
}

__attribute__((weak)) __attribute__((noreturn)) void sh_exit(int code)
{
    banix_exit(code);
}

#endif /* SH_UTIL_SYSCALL_DECL_ONLY */

#endif /* BANIX_USER_CMD_SH_UTIL_H */
