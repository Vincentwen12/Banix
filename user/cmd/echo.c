/*
 * Banix — echo: 把 argv[1..] 用**单个空格**连接, 末尾加一个换行, 写到 stdout。
 *
 * 它同时是**阶段 6 argv 传递契约的验证器**。SYS_spawn 负责把 argv 摆到新进程的
 * 用户栈上 (布局见 user/lib/start.S 顶部注释), start.S 取出 argc/argv 后调
 * main(argc, argv)。所以 "echo a b c 打出 a b c\n" 这件事本身就是证据:
 *   - argc 数错     -> 少打/多打参数;
 *   - argv[i] 错位  -> 打出来的字符串不是传进来的那几个;
 *   - 缺终止 NULL   -> 循环越界读到脏数据 (下面还会显式抓 argv[i] == NULL);
 *   - 缺空格/多空格 -> 逐字节对比立刻发现。
 * 正因为它被当证据用, 输出必须**精确**: 参数之间恰好一个空格, 结尾恰好一个换行,
 * 不加引号、不做转义、不吞掉空参数 (空字符串参数照样贡献一个分隔空格)。
 *
 * 没有 libc: 字符串长度与"写满"循环都在本文件里自己实现 (static, 不外泄符号)。
 */

#include <stdint.h>

#include <banix/syscall.h>

#include "../lib/syscall.h"

#define STDOUT_FD 1
#define STDERR_FD 2

/* 单次 write 的上限。include/banix/syscall.h 写明 len 上限 4096 (超过 -> EINVAL),
 * 所以按 4096 分块; 超出部分继续用下一次 write 送完, 不依赖内核替我们写全。 */
#define WRITE_CHUNK_MAX 4096u

static uint64_t str_len(const char *s)
{
    uint64_t n = 0;

    while (s[n] != '\0')
        n++;

    return n;
}

/*
 * 把 len 字节全部写到 fd。返回值: 写出的字节数 (>= 0), 或负的错误码。
 * write 可能短写 (返回 < 请求长度), 所以必须循环; 返回 0 表示毫无进展, 当失败处理,
 * 否则会变成一个死循环 —— 这类"内核返回 0 就转不动"的路径必须在用户态就地断开。
 */
static int64_t write_all(int fd, const char *buf, uint64_t len)
{
    uint64_t done = 0;

    while (done < len) {
        uint64_t chunk = len - done;
        int64_t  n;

        if (chunk > WRITE_CHUNK_MAX)
            chunk = WRITE_CHUNK_MAX;

        n = banix_write(fd, buf + done, chunk);
        if (n < 0)
            return n;
        if (n == 0)
            return -1;

        done += (uint64_t)n;
    }

    return (int64_t)done;
}

int main(int argc, char **argv)
{
    int64_t rc;
    int     i;

    /* 防御: argc > 1 却没有 argv 指针说明内核摆栈时出了大问题。真遇到就明确报错
       退出, 而不是解引用空指针 (在 Ring 3 里那会变成一次 page fault 退出, 现场
       反而看不出是 argv 的问题)。这条消息走 **fd 2**: stdout 是给 argv 契约做证据的,
       不能被内部错误污染。 */
    if (argc > 1 && argv == NULL) {
        (void)write_all(STDERR_FD, "echo: argv is NULL\n", str_len("echo: argv is NULL\n"));
        return 1;
    }

    for (i = 1; i < argc; i++) {
        if (i > 1) {
            rc = write_all(STDOUT_FD, " ", 1);
            if (rc < 0)
                return 1;
        }

        /* argv[i] == NULL 而 i < argc: argv 与 argc 不一致。把它**打出来**当证据,
           而不是静默跳过 —— 静默跳过会让"少了一个参数"看起来像"本来就没传"。 */
        if (argv[i] == NULL) {
            rc = write_all(STDOUT_FD, "(null)", str_len("(null)"));
            if (rc < 0)
                return 1;
            continue;
        }

        rc = write_all(STDOUT_FD, argv[i], str_len(argv[i]));
        if (rc < 0)
            return 1;
    }

    rc = write_all(STDOUT_FD, "\n", 1);

    return (rc < 0) ? 1 : 0;
}
