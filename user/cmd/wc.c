/*
 * Banix — wc: 数行 / 单词 / 字节。
 *
 *   wc [-l] [-w] [-c] [file]
 *
 * 为什么它是阶段 7 的关键命令: 管道的正确性(父进程关没关写端、EOF 有没有传到)
 * 只能靠**数字**精确断言 —— `echo hi | wc -c` 必须恰好是 3, 多一个字节都说明
 * 管道里混进了别的东西。所以本命令的输出格式刻意做到"一眼可断言":
 *   - 默认三个数, 顺序固定: 行 单词 字节, 之间恰好一个空格;
 *   - 只给一个标志就只打一个数 (便于 `wc -l` 这种判决性断言);
 *   - **给了文件操作数时**才在数字后追加 " <文件名>" (与 GNU wc 一致);
 *     从 stdin 读时只有数字 —— 管道里就是这样用的。
 *
 * 无 libc: 数字转十进制、写满循环、读循环都在下面 static 函数里。
 * 所有系统调用走 sh_util.h 的 sh_* 出口 (于是宿主机测试能给强定义覆盖)。
 */

#include <stdint.h>

#include <banix/fcntl.h>
#include <banix/syscall.h>

#include "sh_util.h"

#define STDOUT_FD 1
#define STDERR_FD 2
#define STDIN_FD  0

/* 单次 write 上限 4096 (见 banix/syscall.h) —— 2048 稳稳在限内。 */
#define WC_BUF 2048u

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

/* 十进制; 返回 0 成功, -1 写失败。 */
static int out_u64(int fd, uint64_t v)
{
    char     tmp[24];
    int      n = 0;

    if (v == 0u) {
        tmp[n++] = '0';
    } else {
        char rev[24];
        int  r = 0;

        while (v > 0u && r < (int)sizeof rev) {
            rev[r++] = (char)('0' + (int)(v % 10u));
            v /= 10u;
        }
        while (r > 0)
            tmp[n++] = rev[--r];
    }

    return (write_all(fd, tmp, (uint64_t)n) < 0) ? -1 : 0;
}

struct counts {
    uint64_t lines;
    uint64_t words;
    uint64_t bytes;
};

static int is_space_c(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

/* 在块边界上也要正确: in_word 由调用方跨块保持。 */
static void count_buf(const char *b, uint64_t n, struct counts *c, int *in_word)
{
    for (uint64_t i = 0; i < n; i++) {
        const char ch = b[i];

        c->bytes++;
        if (ch == '\n')
            c->lines++;

        if (is_space_c(ch)) {
            *in_word = 0;
        } else if (!*in_word) {
            *in_word = 1;
            c->words++;
        }
    }
}

static int wc_fd(int fd, struct counts *c)
{
    char buf[WC_BUF];
    int  in_word = 0;

    for (;;) {
        const int64_t n = sh_read(fd, buf, sizeof buf);

        if (n == BANIX_EAGAIN) {
            (void)sh_sched_yield();
            continue;
        }
        if (n < 0)
            return (int)n;
        if (n == 0)
            return 0;

        count_buf(buf, (uint64_t)n, c, &in_word);
    }
}

static void usage(void)
{
    err_str("usage: wc [-l] [-w] [-c] [file]\n");
}

int main(int argc, char **argv)
{
    int      want_lines = 0;
    int      want_words = 0;
    int      want_bytes = 0;
    const char *file = NULL;
    struct counts c;

    c.lines = 0;
    c.words = 0;
    c.bytes = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];

        if (a == NULL)
            continue;

        if (a[0] == '-' && a[1] != '\0') {
            if (sh_streq(a, "--help") || sh_streq(a, "-h")) {
                out_str(STDOUT_FD, "usage: wc [-l] [-w] [-c] [file]   (default: all three)\n");
                return 0;
            }
            for (int k = 1; a[k] != '\0'; k++) {
                if (a[k] == 'l')      want_lines = 1;
                else if (a[k] == 'w') want_words = 1;
                else if (a[k] == 'c') want_bytes = 1;
                else {
                    err_str("wc: unknown option\n");
                    usage();
                    return 1;
                }
            }
            continue;
        }

        if (file != NULL) {
            err_str("wc: too many operands\n");
            usage();
            return 1;
        }
        file = a;
    }

    if (!want_lines && !want_words && !want_bytes) {
        want_lines = want_words = want_bytes = 1;   /* 默认全打 */
    }

    if (file != NULL) {
        const int64_t fd = sh_open(file, (int)BANIX_O_RDONLY, 0u);

        if (fd < 0) {
            err_str("wc: ");
            err_str(file);
            err_str(": ");
            err_str(banix_strerror((int)fd));
            err_str("\n");
            return 1;
        }

        {
            const int rc = wc_fd((int)fd, &c);

            (void)sh_close((int)fd);
            if (rc < 0) {
                err_str("wc: ");
                err_str(file);
                err_str(": read: ");
                err_str(banix_strerror(rc));
                err_str("\n");
                return 1;
            }
        }
    } else {
        const int rc = wc_fd(STDIN_FD, &c);

        if (rc < 0) {
            err_str("wc: stdin: ");
            err_str(banix_strerror(rc));
            err_str("\n");
            return 1;
        }
    }

    {
        int first = 1;

        if (want_lines) {
            if (out_u64(STDOUT_FD, c.lines) < 0) return 1;
            first = 0;
        }
        if (want_words) {
            if (!first) out_str(STDOUT_FD, " ");
            if (out_u64(STDOUT_FD, c.words) < 0) return 1;
            first = 0;
        }
        if (want_bytes) {
            if (!first) out_str(STDOUT_FD, " ");
            if (out_u64(STDOUT_FD, c.bytes) < 0) return 1;
        }
        if (file != NULL) {
            out_str(STDOUT_FD, " ");
            out_str(STDOUT_FD, file);
        }
        out_str(STDOUT_FD, "\n");
    }

    return 0;
}
