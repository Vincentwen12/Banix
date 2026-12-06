/*
 * Banix — ls: 列出目录项。
 *
 * 读目录的契约 (include/banix/stat.h 冻结, 这是本命令的核心依赖):
 *   在**目录 fd** 上 read() **每次返回恰好一条** struct banix_dirent, 读完返回 0。
 * 因此遍历就是"循环 read 一条 -> 打印 d_name -> 直到返回 0"。三处必须照这个约定写:
 *   - 结束条件是 n == 0, **不是** n < sizeof(struct banix_dirent)
 *     (每次本来就是一条, 把它当"短读"会立刻误判成结束);
 *   - 传进去的缓冲是 sizeof(struct banix_dirent), 与内核的一条记录等大;
 *   - read 返回的字节数若既非 0 也不等于一条记录的大小, 说明两端对契约的理解
 *     不一致 —— 这种情况打到 **stderr** 报警, 不打 stdout, 免得污染给测试断言的输出。
 *
 * 用法: ls [path ...]
 *   无参数        -> 列 "." (当前目录);
 *   参数是目录    -> 列它的条目;
 *   参数是普通文件-> 像真实 ls 一样直接把该操作数打出来 (一行);
 *   任一参数失败  -> 往 fd 2 打一行错误, 继续处理后面的参数, 最终退出码 1。
 *
 * 目录项后缀: 是目录就加 "/" 便于辨认。类型优先取 dirent 自带的 d_type;
 * 只有当 d_type == 0 (未知) 时才额外 stat() 一次 —— 能省的系统调用就省掉。
 *
 * 没有 libc: 所有辅助函数都是 static, 且本命令不放任何非 static 的全局符号
 * (user/cmd 下的文件是共享的, 重复定义会让链接直接失败)。
 */

#include <stdint.h>

#include <banix/fcntl.h>
#include <banix/stat.h>
#include <banix/syscall.h>

#include "../lib/syscall.h"

#define STDOUT_FD 1
#define STDERR_FD 2

/* 拼 "path/name" 用的缓冲。路径长度上限见 BANIX_ENAMETOOLONG 的语义, 512 足够
   覆盖阶段的 VFS; 真超了 join_path 返回 NULL, 调用方按"未知类型"降级。 */
#define LS_PATH_MAX 512u

static uint64_t str_len(const char *s)
{
    uint64_t n = 0;

    while (s[n] != '\0')
        n++;

    return n;
}

/* 把 len 字节写满 fd; 返回写出字节数, 或负的错误码。 */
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

static void err_str(const char *s)
{
    (void)write_all(STDERR_FD, s, str_len(s));
}

/* 往 fd 2 打 "ls: <path>: <符号错误名>\n"。 */
static void err_path(const char *path, int64_t err)
{
    const char *name = banix_strerror((int)err);

    err_str("ls: ");
    (void)write_all(STDERR_FD, path, str_len(path));
    err_str(": ");
    err_str(name);
    err_str("\n");
}

/*
 * 把 path 与 name 拼成 "path/name" 写进 buf。path 已以 '/' 结尾时不重复加分隔符,
 * 这样 "/" 也能正确拼出 "/name"。成功返回 buf, 缓冲不足或参数非法返回 NULL。
 */
static const char *join_path(char *buf, uint64_t cap, const char *path, const char *name)
{
    uint64_t plen = str_len(path);
    uint64_t nlen = str_len(name);
    int      sep  = (plen > 0 && path[plen - 1] != '/');
    uint64_t need = plen + (uint64_t)(sep ? 1 : 0) + nlen + 1u;
    uint64_t o    = 0;
    uint64_t i;

    if (need > cap)
        return NULL;

    for (i = 0; i < plen; i++)
        buf[o++] = path[i];
    if (sep)
        buf[o++] = '/';
    for (i = 0; i < nlen; i++)
        buf[o++] = name[i];
    buf[o] = '\0';

    return buf;
}

/*
 * 这条目录项是目录吗?
 * 先用 d_type (VFS 直接给类型, 零额外系统调用); d_type == 0 表示未知, 这时才
 * 用 "<dirpath>/<name>" stat 一次。判断不出来就当普通文件 (不加 "/"), 宁可少个
 * 装饰也不要错标。
 */
static int dirent_is_dir(const char *dirpath, const struct banix_dirent *de)
{
    char              path[LS_PATH_MAX];
    struct banix_stat st;

    if (de->d_type != 0)
        return BANIX_S_ISDIR(de->d_type) ? 1 : 0;

    if (join_path(path, LS_PATH_MAX, dirpath, de->d_name) == NULL)
        return 0;

    if (banix_stat(path, &st) != 0)
        return 0;

    return BANIX_S_ISDIR(st.st_mode) ? 1 : 0;
}

/* 列一个目录。返回 0 成功, -1 失败。 */
static int list_dir(const char *path)
{
    int64_t fd;
    int     status = 0;
    int     warned = 0;   /* 契约不一致只在每个目录报一次, 免得大目录刷屏 */

    /* 只用 O_RDONLY: O_DIRECTORY 虽然已定义, 但"打开目录"本来就该靠 VFS 判类型,
       不必依赖一个会被严格校验的标志位 (万一它被当成未知位回 EINVAL, ls 就整个
       用不了了, 而真正需要它的信息 stat 也能给)。 */
    fd = banix_open(path, BANIX_O_RDONLY, 0);
    if (fd < 0) {
        err_path(path, fd);
        return -1;
    }

    for (;;) {
        struct banix_dirent de;
        char                name[sizeof(((struct banix_dirent *)0)->d_name) + 1u];
        uint32_t            nl;
        uint32_t            i;
        int64_t             n;

        for (i = 0; i < (uint32_t)sizeof(de); i++)
            ((char *)&de)[i] = 0;

        n = banix_read((int)fd, &de, (uint64_t)sizeof(de));
        if (n < 0) {
            err_path(path, n);
            status = -1;
            break;
        }
        if (n == 0)
            break;   /* 逐条返回, 0 = 读完了 */

        if ((uint64_t)n != (uint64_t)sizeof(de) && !warned) {
            /* 契约不一致: 内核应当每次回恰好一条。报 stderr (不污染 stdout), 且每个
               目录只报一次 —— 否则一个 N 条记录的目录会刷出 N 行同样的字。 */
            warned = 1;
            err_str("ls: ");
            (void)write_all(STDERR_FD, path, str_len(path));
            err_str(": short dirent read (expected one banix_dirent)\n");
        }

        /* d_name 承诺 NUL 结尾, 这里仍按 d_namlen 截断并自己收尾:
           内核若给了更短的 namlen, 不该把残留字节打出去。 */
        nl = de.d_namlen;
        if (nl > (uint32_t)sizeof(de.d_name))
            nl = (uint32_t)sizeof(de.d_name);
        for (i = 0; i < nl && de.d_name[i] != '\0'; i++)
            name[i] = de.d_name[i];
        name[i] = '\0';

        (void)write_all(STDOUT_FD, name, str_len(name));
        if (dirent_is_dir(path, &de))
            (void)write_all(STDOUT_FD, "/", 1);
        (void)write_all(STDOUT_FD, "\n", 1);
    }

    if (banix_close((int)fd) < 0 && status == 0)
        status = -1;

    return status;
}

int main(int argc, char **argv)
{
    int status = 0;
    int i;

    if (argc < 2) {
        return (list_dir(".") < 0) ? 1 : 0;
    }

    for (i = 1; i < argc; i++) {
        struct banix_stat st;
        int64_t          sr;

        if (argv[i] == NULL)
            continue;

        sr = banix_stat(argv[i], &st);

        /* stat 成功且不是目录 -> 按真实 ls 的规矩, 直接把操作数本身打出来。 */
        if (sr == 0 && !BANIX_S_ISDIR(st.st_mode)) {
            (void)write_all(STDOUT_FD, argv[i], str_len(argv[i]));
            (void)write_all(STDOUT_FD, "\n", 1);
            continue;
        }

        /* 目录; 或者 stat 不可用 (那就交给 open/read 去判定, 别在这里武断报错)。 */
        if (list_dir(argv[i]) < 0)
            status = 1;
    }

    return status;
}
