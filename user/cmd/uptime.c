/*
 * Banix — uptime: 通过**用户态驱动框架**向已登记的时间服务要开机时长。
 *
 * 这是"用户态服务被另一个进程调用"这条链路的用户态证据:
 *   shell (进程 A) spawn 出 uptime (进程 B) -> B 调 SYS_drv_call("time", ...)
 *   -> 内核按名字查表 -> 跳到 time_srv 登记的方法 (见 include/banix/driver.h)。
 * 与 shell 自己直接调库函数不同, 这里**必须**走系统调用 + 名字查表, 所以它一旦
 * 打印出毫秒数, 就说明"登记 + 跨进程按名调用"整条链是通的。
 *
 * 退出码约定 (shell 演示会依赖它们区分故障点):
 *   0 = 成功;
 *   1 = 时间服务没在跑 (-BANIX_ENOENT: 没有这个名字的驱动);
 *   2 = 驱动框架不可用 (-BANIX_ENOSYS: 阶段 6 的跨地址空间硬边界, 见 driver.h);
 *   3 = 其它错误 (打印具体错误码, 便于定位)。
 *
 * 没有 libc: 字符串/十进制转换都在本文件里自己实现 (全 static)。
 */

#include <stdint.h>

#include <banix/driver.h>
#include <banix/error.h>
#include <banix/syscall.h>

#include "../lib/syscall.h"

#define STDOUT_FD 1
#define STDERR_FD 2

/*
 * SYS_drv_call 的本地包装。user/lib/syscall.h 里还没有 drv_* 的具名包装
 * (那个文件不属于本任务), 所以这里按同样的风格自己包一层: 号位从宏取,
 * 参数顺序 = ABI 冻结的 (name, method, arg, out_ptr)。
 */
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

static void out_u64(int fd, uint64_t v)
{
    char     rev[24];
    char     buf[24];
    uint64_t i = 0;

    if (v == 0)
        rev[i++] = '0';
    while (v != 0) {
        rev[i++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    for (uint64_t j = 0; j < i; j++)
        buf[j] = rev[i - 1 - j];

    (void)banix_write(fd, buf, i);
}

static void out_i64(int fd, int64_t v)
{
    if (v < 0) {
        out_str(fd, "-");
        out_u64(fd, (uint64_t)(-(v + 1)) + 1u);   /* 避免 INT64_MIN 取负溢出 */
    } else {
        out_u64(fd, (uint64_t)v);
    }
}

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    uint64_t ms = 0;

    /* out_ptr 交给时间服务填; 方法自己也可以只用返回值, 这里两个都看 */
    int64_t rc = drv_call("time", BANIX_TIME_METHOD_GET_UPTIME_MS, 0u, &ms);

    if (rc == (int64_t)BANIX_ENOENT) {
        /* 框架在, 但 "time" 没登记 (time_srv 没被拉起/已退出) */
        out_str(STDERR_FD, "uptime: time service not running\n");
        banix_exit(1);
    }
    if (rc == (int64_t)BANIX_ENOSYS) {
        /* 阶段 6: 调用方地址空间与登记时不同 -> 框架明确拒绝, 绝不跳过去执行 */
        out_str(STDERR_FD, "uptime: driver framework unavailable\n");
        banix_exit(2);
    }
    if (rc < 0) {
        out_str(STDERR_FD, "uptime: unexpected error rc=");
        out_i64(STDERR_FD, rc);
        out_str(STDERR_FD, "\n");
        banix_exit(3);
    }

    /* 成功: 优先用 out_ptr 的值; 若驱动只填了返回值, 退回用返回值 */
    uint64_t shown = (ms != 0u) ? ms : (uint64_t)rc;

    out_str(STDOUT_FD, "uptime: ");
    out_u64(STDOUT_FD, shown);
    out_str(STDOUT_FD, " ms\n");

    banix_exit(0);
}
