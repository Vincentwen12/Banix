/*
 * Banix — 时间服务 (用户态驱动示例, 阶段 6 / P6-6)
 *
 * 它演示"用户态服务被登记 + 被调用"的完整链路:
 *   1. 用 SYS_drv_register (21) 把自己的**方法表**登记进内核 (名字 "time");
 *   2. 通过 SYS_drv_call (22) 按名字+方法号调用自己的方法, 拿到驱动返回值;
 *   3. 把结果写到 stdout (fd 1) —— 这条输出就是"链路真的通了"的证据。
 *
 * ---------------------------- 诚实标注: tick 的来源 ----------------------------
 * 阶段 6 **没有**"用户态进程直接读系统 tick"的系统调用 (加一个要改冻结的
 * include/banix/syscall.h, 明确不做)。所以本服务自己维护一个单调计数器:
 *   每次方法被调用 +1 (TICKS 粒度), uptime 就取 counter * 10 ms (100 Hz 的 tick)。
 * 这样"服务被调用了几次"是可观测、可断言的; 而 TICKS 的**真实来源**留到阶段 7:
 * 届时把用户态下面的 `g_ticks` 换成从内核取的真实 tick (例如新增 SYS_clock 或
 * 经 IPC 向内核的时间驱动要) —— 方法号与 ABI 都不用变, 换掉这个计数器即可。
 *
 * ---------------------------- 与内核的约定 ----------------------------
 *   - 方法签名: long method(uint64_t arg, uint64_t out_ptr), **返回值必须 >= 0**
 *     (负值被内核保留给错误码; 见 include/banix/driver.h 的返回值约定);
 *   - out_ptr != 0 时写一个 uint64_t; 传 0 表示"只要返回值, 不要输出"。
 * 没有 libc: 字符串/十进制转换都在本文件里自己实现。
 */

#include <stdint.h>

#include <banix/driver.h>
#include <banix/syscall.h>

#include "../lib/syscall.h"

#define STDOUT_FD 1

/* method() 的返回语义: >= 0 = 驱动自己的值 (内核原样透传) */
#define TIME_OK 0

/*
 * 服务状态。阶段 6 的唯一"时钟"来源就是这个被调用次数计数器。
 * 注意: 方法是在内核里被间接调起来的, 与主流程共享同一个地址空间与同一份可写数据,
 * 因此下面这个 static 变量对两边都是可见的 —— 这正是"服务真的被调用过"的证据。
 */
static volatile uint64_t g_ticks;

/* ---------------------------- 方法实现 ---------------------------- */

/* TIME_GET_TICKS: 返回当前 tick 计数; out_ptr 非 0 时也写一份 */
static long time_get_ticks(uint64_t arg, uint64_t out_ptr)
{
    (void)arg;

    g_ticks++;                              /* 每次被调用都前进, 于是调用可观测 */

    if (out_ptr != 0u)
        *(volatile uint64_t *)(uintptr_t)out_ptr = g_ticks;

    return (long)g_ticks;
}

/* TIME_GET_UPTIME_MS: tick 折毫秒 (100 Hz -> 1 tick = 10 ms) */
static long time_get_uptime_ms(uint64_t arg, uint64_t out_ptr)
{
    (void)arg;

    uint64_t ms = g_ticks * 10u;
    if (out_ptr != 0u)
        *(volatile uint64_t *)(uintptr_t)out_ptr = ms;

    return (long)ms;
}

/* ---------------------------- 用户态 syscall 包装 ----------------------------
 * 号位从 <banix/syscall.h> 的宏取 (不在用户态再抄一份数字)。
 */

/* 登记方法表: desc 是用户态指针, 内核会整份拷进去再校验 */
static int64_t banix_drv_register(const struct banix_driver_desc *desc)
{
    return banix_syscall6(BANIX_SYS_drv_register, (uint64_t)(uintptr_t)desc,
                          0, 0, 0, 0, 0);
}

/* 调用: name 是用户态字符串; method 是方法号; arg/out_ptr 按方法约定解释 */
static int64_t banix_drv_call(const char *name, uint64_t method,
                              uint64_t arg, void *out_ptr)
{
    return banix_syscall6(BANIX_SYS_drv_call, (uint64_t)(uintptr_t)name,
                          method, arg, (uint64_t)(uintptr_t)out_ptr, 0, 0);
}

/* ---------------------------- 极简输出 (无 libc) ---------------------------- */

static uint64_t str_len(const char *s)
{
    uint64_t n = 0;
    while (s[n] != '\0')
        n++;
    return n;
}

static void out_str(const char *s)
{
    (void)banix_write(STDOUT_FD, s, str_len(s));
}

static void out_u64(uint64_t v)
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

    (void)banix_write(STDOUT_FD, buf, i);
}

static void out_i64(int64_t v)
{
    if (v < 0) {
        out_str("-");
        out_u64((uint64_t)(-(v + 1)) + 1u);  /* 避免 INT64_MIN 取负溢出 */
    } else {
        out_u64((uint64_t)v);
    }
}

/* ---------------------------- main ---------------------------- */

static const struct banix_driver_desc g_time_desc = {
    .name      = "time",
    .version   = BANIX_DRIVER_ABI_VERSION,
    .n_methods = 2u,
    .method = {
        (uint64_t)(uintptr_t)&time_get_ticks,       /* BANIX_TIME_METHOD_GET_TICKS     */
        (uint64_t)(uintptr_t)&time_get_uptime_ms,   /* BANIX_TIME_METHOD_GET_UPTIME_MS */
    },
    .reserved = { 0u, 0u, 0u, 0u },
};

int main(int argc, char **argv, char **envp)
{
    (void)argc;
    (void)argv;
    (void)envp;

    /* 1) 登记: desc 里全是定宽字段 + 方法号数组, 内核会拷整份再校验 */
    int64_t rc = banix_drv_register(&g_time_desc);
    if (rc != (int64_t)BANIX_OK) {
        out_str("time_srv: drv_register failed rc=");
        out_i64(rc);
        out_str("\n");
        banix_exit(1);
    }
    out_str("time_srv: registered \"time\" methods=2\n");

    /* 2) 直接调方法 (不带 out_ptr): 返回值就是驱动自己的值 */
    for (int i = 0; i < 3; i++) {
        int64_t ticks = banix_drv_call("time", BANIX_TIME_METHOD_GET_TICKS, 0u, 0);
        if (ticks < 0) {
            out_str("time_srv: drv_call(GET_TICKS) failed rc=");
            out_i64(ticks);
            out_str("\n");
            banix_exit(1);
        }
        out_str("time_srv: ticks=");
        out_u64((uint64_t)ticks);
        out_str("\n");
    }

    /* 3) 带 out_ptr 调一次: 内核把 (arg, out_ptr) 原样交给方法, 由方法写回 */
    uint64_t uptime = 0;
    int64_t ret = banix_drv_call("time", BANIX_TIME_METHOD_GET_UPTIME_MS, 0u, &uptime);
    if (ret < 0) {
        out_str("time_srv: drv_call(GET_UPTIME_MS) failed rc=");
        out_i64(ret);
        out_str("\n");
        banix_exit(1);
    }
    out_str("time_srv: uptime_ms=");
    out_u64(uptime);
    out_str(" (ret=");
    out_u64((uint64_t)ret);
    out_str(")\n");

    /* 4) 错误路径也要能观察到, 但不能崩: 未登记的名字 -> -ENOENT */
    int64_t bad = banix_drv_call("no-such-driver", 0u, 0u, 0);
    out_str("time_srv: unknown name -> ");
    out_i64(bad);
    out_str("\n");
    if (bad != (int64_t)BANIX_ENOENT) {
        out_str("time_srv: expected -ENOENT\n");
        banix_exit(1);
    }

    out_str("time_srv: done\n");
    banix_exit(0);
}
