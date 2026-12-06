/*
 * Banix — cat: 依次把每个文件操作数的内容写到 stdout。
 *
 * 语义 (与真实 cat 对齐到够用的程度):
 *   cat <file>...   每个文件: open(O_RDONLY) -> 循环 read -> 原样 write 到 fd 1;
 *                   某个文件打不开或读出错 -> 往 fd 2 打一行错误, **继续处理下一个**,
 *                   但最终退出码非 0 (只要有一个失败就是 1)。
 *   cat (无参数)    打用法到 fd 2 并返回 1。刻意**不**从 fd 0 读: 交互环境下
 *                   "cat 无参数"会挂住等输入, 对自动化测试是最难查的一种失败。
 *   cat 不处理 "-"   (阶段 5 不做 stdin 约定)。
 *
 * 关于写: write 的上限是 4096 (见 include/banix/syscall.h), 所以读缓冲取 2048,
 * 稳稳落在上限之内; 短写由 write_all() 循环补完, 不假设一次 write 能吃下全部。
 *
 * 目录: 直接 cat 一个目录会读到 banix_dirent 记录 (二进制), 打到控制台是垃圾。
 * 所以先 stat 判类型 —— 注意**只在 stat 成功且确实是目录时**才拒绝, stat 本身
 * 失败时照旧尝试读取, 免得因为一个还没实现的调用把能读的文件也变成错误。
 *
 * 没有 libc: 下面几个 static 函数就是本程序全部的"运行时"。
 */

#include <stdint.h>

#include <banix/fcntl.h>
#include <banix/stat.h>
#include <banix/syscall.h>

#include "../lib/syscall.h"

#define STDOUT_FD 1
#define STDERR_FD 2

/* 见文件头: 2048 是为了不贴着 write 的 4096 上限。 */
#define CAT_BUF_SIZE 2048u

static uint64_t str_len(const char *s)
{
    uint64_t n = 0;

    while (s[n] != '\0')
        n++;

    return n;
}

/* 把 len 字节写满 fd; 返回写出字节数, 或负的错误码。短写继续, 0 进展视为失败。 */
static int64_t write_all(int fd, const char *buf, uint64_t len)
{
    uint64_t done = 0;

    while (done < len) {
        uint64_t chunk = len - done;
        int64_t  n;

        if (chunk > 4096u)
            chunk = 4096u;

        n = banix_write(fd, buf + done, chunk);
        if (n < 0)
            return n;
        if (n == 0)
            return -1;

        done += (uint64_t)n;
    }

    return (int64_t)done;
}

/* 往 fd 2 打一段字面量。 */
static void err_str(const char *s)
{
    (void)write_all(STDERR_FD, s, str_len(s));
}

/* 往 fd 2 打 "cat: <path>: <符号错误名>\n" (符号名来自 banix_strerror, 它吃负值)。 */
static void err_path(const char *path, int64_t err)
{
    const char *name = banix_strerror((int)err);

    err_str("cat: ");
    (void)write_all(STDERR_FD, path, str_len(path));
    err_str(": ");
    err_str(name);
    err_str("\n");
}

/* 读一个文件并拷到 stdout。返回 0 成功, -1 失败 (失败细节已经打到 fd 2)。 */
static int cat_file(const char *path)
{
    char             buf[CAT_BUF_SIZE];
    struct banix_stat st;
    int64_t          fd;
    int              status = 0;

    /* 目录先挡掉 (理由见文件头)。stat 失败时不动声色地继续走 open。 */
    if (banix_stat(path, &st) == 0 && BANIX_S_ISDIR(st.st_mode)) {
        err_path(path, (int64_t)BANIX_EISDIR);
        return -1;
    }

    fd = banix_open(path, BANIX_O_RDONLY, 0);
    if (fd < 0) {
        err_path(path, fd);
        return -1;
    }

    for (;;) {
        int64_t n = banix_read((int)fd, buf, CAT_BUF_SIZE);

        if (n < 0) {
            err_path(path, n);
            status = -1;
            break;
        }
        if (n == 0)
            break;   /* EOF */

        if (write_all(STDOUT_FD, buf, (uint64_t)n) < 0) {
            status = -1;
            break;
        }
    }

    {
        int64_t cr = banix_close((int)fd);

        /* 只有前面都成功时才把 close 的错误当成本文件的失败: 否则会让真正的原因
           (读失败) 后面的清理错误盖掉。 */
        if (cr < 0 && status == 0) {
            err_path(path, cr);
            status = -1;
        }
    }

    return status;
}

int main(int argc, char **argv)
{
    int status = 0;
    int i;

    if (argc < 2) {
        err_str("usage: cat <file>...\n");
        return 1;
    }

    for (i = 1; i < argc; i++) {
        if (argv[i] == NULL)
            continue;

        if (cat_file(argv[i]) < 0)
            status = 1;
    }

    return status;
}
