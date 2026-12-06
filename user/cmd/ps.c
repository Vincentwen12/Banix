/*
 * Banix — ps: 阶段 6 的诚实版 "ps"。
 *
 * **阶段 6 没有任何"枚举进程"的系统调用** (要枚举得先有 SYS_proc_list, 属于阶段 7)。
 * 所以本命令**不假装**能列进程: 它明确打印"未实现"并以退出码 2 结束 —— 诚实的失败
 * 比编一份假的进程表好。这是刻意的行为, 不是没写完。
 *
 * 额外做一件**现在真的做得到**的事: 用驱动框架按名字探一下 "time" 服务在不在。
 * 这既让 ps 至少能给出一点有用信息, 也顺便当了 driver framework 跨进程调用的
 * 第二个用户态验证点 (第一个是 user/cmd/uptime.c)。
 *
 * 退出码:
 *   2 = ps 本身未实现 (阶段 6 的固定语义)
 *   (探测结果只影响打印内容, 不改变退出码 —— ps 的"未实现"与 time 服务在不在无关。)
 *
 * 没有 libc: 全部辅助函数都是 static。
 */

#include <stdint.h>

#include <banix/driver.h>
#include <banix/error.h>
#include <banix/syscall.h>

#include "../lib/syscall.h"

#define STDOUT_FD 1
#define STDERR_FD 2

/* SYS_drv_call 的本地包装 (与 user/cmd/uptime.c 同风格, 号位从宏取) */
static int64_t drv_call(const char *name, uint64_t method, uint64_t arg, void *out_ptr)
{
    return banix_syscall6(BANIX_SYS_drv_call,
                          (uint64_t)(uintptr_t)name,
                          method,
                          arg,
                          (uint64_t)(uintptr_t)out_ptr,
                          0, 0);
}

static uint64_t str_len(const char *s)
{
    uint64_t n = 0;
    while (s[n] != '\0')
        n++;
    return n;
}

static void out_str(int fd, const char *s)
{
    (void)banix_write(fd, s, str_len(s));
}

static void out_i64(int fd, int64_t v)
{
    char     rev[24];
    char     buf[24];
    uint64_t i = 0;
    uint64_t u;

    if (v < 0) {
        out_str(fd, "-");
        u = (uint64_t)(-(v + 1)) + 1u;
    } else {
        u = (uint64_t)v;
    }

    if (u == 0)
        rev[i++] = '0';
    while (u != 0) {
        rev[i++] = (char)('0' + (u % 10u));
        u /= 10u;
    }
    for (uint64_t j = 0; j < i; j++)
        buf[j] = rev[i - 1 - j];

    (void)banix_write(fd, buf, i);
}

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    /*
     * 第一行就是本命令的结论: 阶段 6 不支持枚举进程。
     * 走 stdout: 这是命令的输出 (shell 演示与验收脚本都读 stdout)。
     */
    out_str(STDOUT_FD, "ps: not implemented in phase 6 (needs SYS_proc_list)\n");

    /*
     * 能做到的部分: 按名字探测已登记的驱动。
     * 注意这只是"探一个已知名字", **不是**枚举 —— 表里有几个驱动、都叫什么,
     * 用户态现在拿不到 (那需要一个 SYS_drv_list 或框架级 LIST 方法, 属阶段 7)。
     */
    uint64_t ms = 0;
    int64_t rc = drv_call("time", BANIX_TIME_METHOD_GET_UPTIME_MS, 0u, &ms);

    if (rc >= 0) {
        out_str(STDOUT_FD, "ps: probe \"time\" -> up ");
        out_i64(STDOUT_FD, rc);
        out_str(STDOUT_FD, " ms (registered driver responds; enumeration still unavailable)\n");
    } else if (rc == (int64_t)BANIX_ENOENT) {
        out_str(STDOUT_FD, "ps: probe \"time\" -> not registered (time_srv is not running)\n");
    } else if (rc == (int64_t)BANIX_ENOSYS) {
        out_str(STDOUT_FD, "ps: probe \"time\" -> driver framework unavailable "
                           "(cross-address-space call refused)\n");
    } else {
        out_str(STDOUT_FD, "ps: probe \"time\" -> error ");
        out_i64(STDOUT_FD, rc);
        out_str(STDOUT_FD, "\n");
    }

    banix_exit(2);
}
