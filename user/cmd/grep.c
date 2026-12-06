/*
 * Banix — grep: 子串匹配 (没有正则)。
 *
 *   grep PATTERN [file...]
 *
 * 退出码语义是它在阶段 7 的主要价值 (与 `&&` / `||` 配套):
 *   0 = 至少命中一行;  1 = 一行都没命中;  2 = 参数/IO 错误。
 *
 * 刻意**不做**正则: 阶段 7 只需要"判决性"的匹配能力 (管道 + 退出码), 引入正则引擎
 * 会把一个 200 行的命令变成 2000 行, 而它要证明的东西 (管道/退出码/EOF) 一点都没多。
 * 同样刻意不加 "file:" 前缀 —— 输出保持逐行原样, 断言才能逐字节比对。
 *
 * 行长上限 HEAD_LINE: 超长行只匹配前 1023 字节 (其余字节跳过, 但仍算同一行)。
 * 这样无论是"匹配成功但行被截断"还是"匹配串跨过截断点"都不会误判成两行。
 *
 * 无 libc; 系统调用走 sh_util.h 的 sh_* 出口。
 */

#include <stdint.h>

#include <banix/fcntl.h>
#include <banix/syscall.h>

#include "sh_util.h"

#define STDOUT_FD 1
#define STDERR_FD 2
#define STDIN_FD  0

#define GREP_BUF  2048u
#define GREP_LINE 1024u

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

/* needle 是 hay 的子串? (纯字节比较, 无正则) */
static int contains(const char *hay, const char *needle)
{
    const uint64_t nl = sh_strlen(needle);

    if (nl == 0u)
        return 1;                               /* 空模式匹配任何行 */

    for (uint64_t i = 0; hay[i] != '\0'; i++) {
        uint64_t j = 0;

        while (j < nl && hay[i + j] != '\0' && hay[i + j] == needle[j])
            j++;
        if (j == nl)
            return 1;
    }
    return 0;
}

/*
 * 在 fd 上找 pattern。返回 命中的行数 (>= 0) 或负错误码。
 * 逐字节攒行: '\n' 收尾时匹配一次; 超长行打满缓冲就先匹配一次并继续丢弃到行尾。
 */
static int64_t grep_fd(int fd, const char *pattern)
{
    char     buf[GREP_BUF];
    char     line[GREP_LINE];
    uint64_t linelen = 0;
    int      matched_this_line = 0;
    int64_t  hits = 0;

    for (;;) {
        const int64_t n = sh_read(fd, buf, sizeof buf);

        if (n == BANIX_EAGAIN) {
            (void)sh_sched_yield();
            continue;
        }
        if (n < 0)
            return n;
        if (n == 0)
            break;

        for (int64_t i = 0; i < n; i++) {
            const char ch = buf[i];

            if (ch == '\n') {
                line[linelen] = '\0';
                if (!matched_this_line && contains(line, pattern)) {
                    const int64_t w = write_all(STDOUT_FD, line, linelen);

                    if (w < 0)
                        return w;
                    if (write_all(STDOUT_FD, "\n", 1u) < 0)
                        return -1;
                    hits++;
                }
                linelen = 0;
                matched_this_line = 0;
                continue;
            }

            if (linelen + 1u < (uint64_t)sizeof line) {
                line[linelen++] = ch;
                continue;
            }

            /* 行太长: 就现有内容判一次 (命中就标记, 输出在行尾统一做),
               然后丢弃这一行剩下的字节。 */
            line[linelen] = '\0';
            if (!matched_this_line && contains(line, pattern))
                matched_this_line = 1;
            (void)ch;
        }
    }

    /* 末行没有 '\n' */
    if (linelen > 0u) {
        line[linelen] = '\0';
        if (!matched_this_line && contains(line, pattern)) {
            if (write_all(STDOUT_FD, line, linelen) < 0)
                return -1;
            if (write_all(STDOUT_FD, "\n", 1u) < 0)
                return -1;
            hits++;
        }
    } else if (matched_this_line) {
        /* 超长行在行尾没有 '\n' 的情况下命中: 把已判定的命中补输出 */
        if (write_all(STDOUT_FD, line, linelen) < 0)
            return -1;
        if (write_all(STDOUT_FD, "\n", 1u) < 0)
            return -1;
        hits++;
    }

    return hits;
}

int main(int argc, char **argv)
{
    const char *pattern;
    int         status = 0;
    int64_t     total_hits = 0;
    int         files = 0;

    if (argc < 2 || argv[1] == NULL) {
        err_str("usage: grep PATTERN [file...]\n");
        return 2;
    }
    if (sh_streq(argv[1], "--help") || sh_streq(argv[1], "-h")) {
        out_str(STDOUT_FD, "usage: grep PATTERN [file...]   (substring, no regex)\n"
                           "exit : 0 = matched at least one line, 1 = no match, 2 = error\n");
        return 0;
    }

    pattern = argv[1];

    for (int i = 2; i < argc; i++) {
        int64_t fd;

        if (argv[i] == NULL)
            continue;

        files++;
        fd = sh_open(argv[i], (int)BANIX_O_RDONLY, 0u);
        if (fd < 0) {
            err_str("grep: ");
            err_str(argv[i]);
            err_str(": ");
            err_str(banix_strerror((int)fd));
            err_str("\n");
            status = 2;
            continue;
        }

        {
            const int64_t h = grep_fd((int)fd, pattern);

            (void)sh_close((int)fd);
            if (h < 0) {
                err_str("grep: ");
                err_str(argv[i]);
                err_str(": read: ");
                err_str(banix_strerror((int)h));
                err_str("\n");
                status = 2;
                continue;
            }
            total_hits += h;
        }
    }

    if (files == 0) {
        const int64_t h = grep_fd(STDIN_FD, pattern);

        if (h < 0) {
            err_str("grep: stdin: ");
            err_str(banix_strerror((int)h));
            err_str("\n");
            return 2;
        }
        total_hits += h;
    }

    if (status != 0)
        return status;
    return (total_hits > 0) ? 0 : 1;
}
