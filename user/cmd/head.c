/*
 * Banix — head: 打印前 N 行 (默认 10)。
 *
 *   head [-n N] [file]
 *
 * 它在阶段 7 的角色是**主动提前退出**, 从而验证管道的 EPIPE 路径:
 *   上游还在写 (`cat big | head -n 1`), head 打完 N 行就 exit —— 内核随即回收它的
 *   fd 表, 读端随之关闭, 上游的 `SYS_write` 于是返回 BANIX_EPIPE。
 *
 * 【阶段 7 的已知差异, 不是遗漏】不实现 SIGPIPE。
 * POSIX 下写一个没有读者的管道会收到 SIGPIPE 而"静默死掉"; 我们没有信号这一层的
 * 默认动作, 所以 write 明确返回 BANIX_EPIPE (宏本身是负数 -22; **不要**在它前面
 * 再加一个负号, 那会变成 +22 —— 极性和阶段 6 那 5 个 bug 是同一类错误),
 * 由命令自己决定怎么办。head 的选择是
 * **正常 exit(0)** (它的任务本来就完成了) —— 这一点在 --help 里也写明。
 *
 * 无 libc; 系统调用走 sh_util.h 的 sh_* 出口。
 */

#include <stdint.h>

#include <banix/error.h>
#include <banix/fcntl.h>
#include <banix/syscall.h>

#include "sh_util.h"

#define STDOUT_FD 1
#define STDERR_FD 2
#define STDIN_FD  0

#define HEAD_BUF 2048u

static int64_t write_all(int fd, const char *buf, uint64_t len)
{
    uint64_t done = 0;

    while (done < len) {
        uint64_t chunk = len - done;
        int64_t  n;

        if (chunk > 4096u)
            chunk = 4096u;

        n = sh_write(fd, buf + done, chunk);
        if (n < 0)
            return n;
        if (n == 0)
            return -1;

        done += (uint64_t)n;
    }

    return (int64_t)done;
}

static void out_str(int fd, const char *s)
{
    (void)write_all(fd, s, sh_strlen(s));
}

static void err_str(const char *s)
{
    out_str(STDERR_FD, s);
}

static void help(void)
{
    out_str(STDOUT_FD,
            "usage: head [-n N] [file]        (default -n 10)\n"
            "note : phase 7 has no SIGPIPE. A write to a pipe whose readers are\n"
            "       all gone returns BANIX_EPIPE, and head treats that as success\n"
            "       (exit 0) -- its job is already done.\n");
}

/* 十进制非负整数; 非法返回 -1。 */
static int parse_count(const char *s, uint64_t *out)
{
    uint64_t v = 0;
    int      any = 0;

    while (*s >= '0' && *s <= '9') {
        any = 1;
        v = v * 10u + (uint64_t)(*s - '0');
        if (v > 1000000000ull)
            v = 1000000000ull;
        s++;
    }
    if (!any || *s != '\0')
        return -1;

    *out = v;
    return 0;
}

/*
 * 打印前 want 行。返回值:
 *   0  = 正常打完 (含"输入提前 EOF")
 *  -1  = 参数/读错误已经报过
 *  -2  = 写 EPIPE (调用方按 exit(0) 处理)
 */
static int head_fd(int fd, uint64_t want)
{
    char     buf[HEAD_BUF];
    char     line[HEAD_BUF];
    uint64_t linelen = 0;
    uint64_t printed = 0;

    if (want == 0u)
        return 0;

    for (;;) {
        const int64_t n = sh_read(fd, buf, sizeof buf);

        if (n == BANIX_EAGAIN) {
            (void)sh_sched_yield();
            continue;
        }
        if (n < 0)
            return (int)n;
        if (n == 0)
            break;                              /* EOF */

        for (int64_t i = 0; i < n; i++) {
            const char ch = buf[i];

            if (linelen + 1u >= (uint64_t)sizeof line) {
                /* 超长行: 先把攒下的部分打出去, 保证输出不丢内容也不越界 */
                const int64_t w = write_all(STDOUT_FD, line, linelen);

                if (w == BANIX_EPIPE)
                    return -2;
                if (w < 0)
                    return -1;
                linelen = 0;
            }
            line[linelen++] = ch;

            if (ch == '\n') {
                const int64_t w = write_all(STDOUT_FD, line, linelen);

                if (w == BANIX_EPIPE)
                    return -2;
                if (w < 0)
                    return -1;
                linelen = 0;
                printed++;
                if (printed >= want)
                    return 0;                   /* 打够了就走 (不等上游) */
            }
        }
    }

    /* 最后一行没有 '\n' 也要打出来 (算作一行) */
    if (linelen > 0u) {
        const int64_t w = write_all(STDOUT_FD, line, linelen);

        if (w == BANIX_EPIPE)
            return -2;
        if (w < 0)
            return -1;
    }

    return 0;
}

int main(int argc, char **argv)
{
    uint64_t    want = 10u;
    const char *file = NULL;
    int64_t     fd = STDIN_FD;
    int         rc;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];

        if (a == NULL)
            continue;

        if (sh_streq(a, "--help") || sh_streq(a, "-h")) {
            help();
            return 0;
        }

        if (a[0] == '-' && a[1] == 'n' && a[2] != '\0') {
            if (parse_count(&a[2], &want) < 0) {
                err_str("head: invalid number\n");
                return 1;
            }
            continue;
        }
        if (sh_streq(a, "-n")) {
            if (i + 1 >= argc || argv[i + 1] == NULL) {
                err_str("head: option requires an argument -- 'n'\n");
                return 1;
            }
            if (parse_count(argv[++i], &want) < 0) {
                err_str("head: invalid number\n");
                return 1;
            }
            continue;
        }
        if (a[0] == '-' && a[1] != '\0') {
            err_str("head: unknown option\n");
            return 1;
        }

        if (file != NULL) {
            err_str("head: too many operands\n");
            return 1;
        }
        file = a;
    }

    if (file != NULL) {
        fd = sh_open(file, (int)BANIX_O_RDONLY, 0u);
        if (fd < 0) {
            err_str("head: ");
            err_str(file);
            err_str(": ");
            err_str(banix_strerror((int)fd));
            err_str("\n");
            return 1;
        }
    }

    rc = head_fd((int)fd, want);

    if (fd != STDIN_FD)
        (void)sh_close((int)fd);

    if (rc == -2)
        return 0;                               /* EPIPE: 该打的都打了, 正常结束 */
    if (rc < 0) {
        err_str("head: read: ");
        err_str(banix_strerror(rc));
        err_str("\n");
        return 1;
    }

    return 0;
}
