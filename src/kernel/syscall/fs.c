/*
 * Banix — 文件系统系统调用 (阶段 5): 号位 8..20 + 覆盖号位 1
 *
 * ============================ 分层与职责 ============================
 * 本文件是"用户态 ABI <-> VFS"之间**唯一**的一层胶水, 它只做四件事:
 *   1. 用户态指针一律经 copy_from_user / copy_to_user / copy_str_from_user;
 *      路径先拷进内核栈缓冲 (VFS_PATH_MAX + 1) 再交给 VFS, 绝不直接解引用;
 *   2. 参数合法性检查 (fd 范围 / whence / len 上限 / 未知 open flags);
 *   3. 把 VFS 的返回值**原样透传** (负错误码一个都不改写, 不吞掉);
 *   4. 把结果整块拷贝回用户空间。
 *
 * **本文件不做任何按文件类型的分派**。普通文件 / 目录 / 管道 / 字符设备的行为
 * 差异全部由 VFS 用 file->fops 分派好了 —— 目录 fd 上 read 返回"恰好一条
 * struct banix_dirent"、管道上 read 会阻塞、管道上 seek 返回 ESPIPE, 都是 VFS
 * (及各自的 fs 实现) 的事。这里只把 vfs_read/vfs_write/vfs_lseek 当成
 * "fd -> 数据操作"的黑盒转发; 一旦在这里按 inode 类型特判, 就会把 VFS 的分层
 * 破坏掉, 而且阶段 6 的新文件类型会漏掉。
 *
 * ============================ SYS_read 的三态 ============================
 *   - 普通文件 fd: vfs_read 返回读到的字节数 -> 原样返回字节数;
 *   - **目录 fd**: vfs_read 返回 sizeof(struct banix_dirent), 即"恰好一条" ->
 *     我们按这个长度整条 copy_to_user 出去 (务必整条, 不能截半条);
 *   - 管道 fd: vfs_read 可能**阻塞**(见 fs/pipe.c), 返回后语义同上。
 * 内核侧缓冲一律 FS_IO_MAX (4096) 字节, 比一条 dirent (280 字节) 大得多, 所以
 * 即使 VFS 在目录 fd 上按"整条"写入也不会溢出我们的栈缓冲。
 * 若用户给的 len 装不下一整条记录 (r > len), 我们返回 -EINVAL 而不是截断 ——
 * 截断会让用户态拿到半条 dirent, 谎报字节数则是更糟的选择。
 *   - **控制台 fd 0**: 与普通文件一样是纯转发 (vfs_read -> 控制台字符设备),
 *     fd 0 不做任何特判, shell 交互模式下的 `read(0, ...)` 因此能拿到整行。
 *
 * !! EAGAIN 契约 (shell 的红线, 别"顺手优化"掉) !!
 *   返回值必须严格二分: **0 = EOF**, **负值 = 错误**。
 *   控制台读会阻塞, 内核侧带超时, 超时返回 BANIX_EAGAIN。BANIX_EAGAIN 必须
 *   **原样透传**, 绝不能被折成 0 —— 一旦折成 0, shell 会把"这一次读超时"当成
 *   "输入结束"从而**静默退出** (最难查的一类 bug)。因此本层:
 *     (1) 判负在判 0 之前: `if (r < 0) return r;`
 *     (2) 不在 syscall 层做重试/让出循环 —— 由 shell 决定 sched_yield() 后重试;
 *     (3) 只有 VFS 真的返回 0 时才把 0 当 EOF 交给用户。
 * ======================================================================
 *
 * ============================ 号位 26/27: dup / dup2 ============================
 * shell 的 `>` / `>>` 重定向的硬需求 (把文件 fd 装到 1 号上)。本层只做参数校验
 * 与转发, 复制逻辑 (file->refcount++ / 目标槽位先关 / oldfd==newfd 幂等) 全部
 * 由 VFS 的 vfs_dup/vfs_dup2 负责 —— 自己再写一份必然与它的引用计数规则撞车。
 * 错误码归属见 fs_dup/fs_dup2 上方注释。
 * ==============================================================================
 *
 * ============================ write 的号位 ============================
 * write 就是**号位 1** (BANIX_SYS_write)。阶段 4 的实现只支持 fd 1/2 且直接
 * console_write; 阶段 5 起 fd 1/2 是**控制台字符设备**, 必须走 VFS 才能让重定向
 * (shell 的 `>` 与管道) 生效。因此 fs_syscall_init() 在号位 1 **覆盖注册** VFS 版
 * write —— 号位本身不变, 变的是语义。
 *
 * 号位 10 是**永久空洞** (阶段 5 草案曾把 write 放在那里, 见 syscall.h 的说明):
 * 本文件**绝不注册**它, 它必须保持未分配 -> 查表为 NULL -> -ENOSYS。
 * 宿主机测试对"号位 1 == VFS 实现, 号位 10 仍为空"有断言, 把这条空洞语义钉住。
 * ======================================================================
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <banix/error.h>
#include <banix/fcntl.h>
#include <banix/stat.h>
#include <banix/syscall.h>

#include <kernel/kprintf.h>
#include <kernel/kstring.h>
#include <kernel/syscall_k.h>
#include <kernel/vfs.h>

/*
 * pipe_create 由 P5-4 提供 (include/kernel/fs/pipe.h, 冻结签名
 *   int pipe_create(struct file **read_end, struct file **write_end); )。
 * 该模块可能尚未落盘, 所以头文件不存在时用与冻结签名一致的前置声明;
 * 一旦 P5-4 落盘, 这里自动改用真头文件 —— 签名不符会立刻编译失败, 而不是
 * 拖到链接期。
 */
#ifdef __has_include
#  if __has_include(<kernel/fs/pipe.h>)
#    include <kernel/fs/pipe.h>
#  else
extern int pipe_create(struct file **read_end, struct file **write_end);
#  endif
#else
extern int pipe_create(struct file **read_end, struct file **write_end);
#endif

/*
 * vfs_fd_install 的声明由**冻结的 kernel/vfs.h** 提供 (就是那条注明"供 SYS_pipe
 * 使用"的注释下面的原型): 成功时装表并把 file 引用交给 fd 表 (调用方不要再自己
 * put), 槽位不足返回 BANIX_EMFILE 且零副作用。本文件不再自带 extern 原型 ——
 * 它既然是对外接口, 就该只有头文件这一处声明, 免得第二个使用者再抄一遍。
 */

/* 单次 read/write 的字节上限 (与阶段 4 的 write 约定一致) */
#define FS_IO_MAX   4096u
/* 路径缓冲: VFS_PATH_MAX 个字符 + NUL。超长路径会被 copy_str_from_user 截成
   VFS_PATH_MAX 个字符, 再被 VFS 判为 ENAMETOOLONG —— 错误码正是我们要透传的。 */
#define FS_PATH_MAX (VFS_PATH_MAX + 1u)

/* 冻结号位自检: 数值一变就必须同步提升 ABI 版本, 这里先钉死。
   write 就在号位 1; 号位 10 是**永久空洞**, 绝不允许出现在注册表里。 */
_Static_assert(BANIX_SYS_write  == 1u,  "ABI: write 就是号位 1 (10 是永久空洞)");
_Static_assert(BANIX_SYS_open   == 8u,  "ABI: open 号位 8");
_Static_assert(BANIX_SYS_read   == 9u,  "ABI: read 号位 9");
_Static_assert(BANIX_SYS_close  == 11u, "ABI: close 号位 11");
_Static_assert(BANIX_SYS_stat   == 12u, "ABI: stat 号位 12");
_Static_assert(BANIX_SYS_fstat  == 13u, "ABI: fstat 号位 13");
_Static_assert(BANIX_SYS_pipe   == 14u, "ABI: pipe 号位 14");
_Static_assert(BANIX_SYS_chdir  == 15u, "ABI: chdir 号位 15");
_Static_assert(BANIX_SYS_getcwd == 16u, "ABI: getcwd 号位 16");
_Static_assert(BANIX_SYS_lseek  == 17u, "ABI: lseek 号位 17");
_Static_assert(BANIX_SYS_unlink == 18u, "ABI: unlink 号位 18");
_Static_assert(BANIX_SYS_mkdir  == 19u, "ABI: mkdir 号位 19");
_Static_assert(BANIX_SYS_rmdir  == 20u, "ABI: rmdir 号位 20");
/*
 * 号位上限与阶段 6 的 21..27 也一起钉住: 21..25 由各自的 owner 实现, 26/27 (dup/
 * dup2) 在本文件注册并转发给 VFS —— 但"号位被悄悄改了"必须在编译期就暴露, 这
 * 正是钉值的价值。ABI 每次增长都要同步更新这一段 (当前 ABI=5)。
 *
 * 【这一段是全仓库 ABI 号位的**唯一钉值点】** —— 阶段 7 把 MAX 从 27 抬到 29 时,
 * 下面那条 MAX 断言立刻编译失败, 逼着把新号位一起钉住, 而不是让号位漂移溜到
 * 运行期才发现。新增号位请**只改这里**(别在各子系统里各钉一份, 那会变成多份真相)。
 */
_Static_assert(BANIX_SYS_drv_register == 21u, "ABI: drv_register 号位 21");
_Static_assert(BANIX_SYS_drv_call     == 22u, "ABI: drv_call 号位 22");
_Static_assert(BANIX_SYS_exec         == 23u, "ABI: exec 号位 23");
_Static_assert(BANIX_SYS_spawn        == 24u, "ABI: spawn 号位 24");
_Static_assert(BANIX_SYS_waitpid      == 25u, "ABI: waitpid 号位 25");
_Static_assert(BANIX_SYS_dup          == 26u, "ABI: dup 号位 26");
_Static_assert(BANIX_SYS_dup2         == 27u, "ABI: dup2 号位 27");
_Static_assert(BANIX_SYS_fork         == 28u, "ABI: fork 号位 28 (阶段 7)");
_Static_assert(BANIX_SYS_getppid      == 29u, "ABI: getppid 号位 29 (阶段 7)");
_Static_assert(BANIX_SYS_exec_elf     == 250u, "ABI: exec_elf 号位 250 (仍是空洞, 恒 ENOSYS)");
_Static_assert(BANIX_SYS_wait         == 251u, "ABI: wait 号位 251 (阶段 7 转正, 不再是空洞)");
_Static_assert(BANIX_SYS_MAX == 29u, "ABI: 号位上限 (21..25 阶段 6, 26/27 重定向, 28/29 阶段 7)");

/* ------------------------------------------------------------------ */
/* 参数校验小工具                                                      */
/* ------------------------------------------------------------------ */

/* open 允许出现的全部位 (fcntl.h 里已定义的, 别的一个都不许出现)。 */
#define FS_OPEN_KNOWN_BITS                                                     \
    (BANIX_O_ACCMODE | BANIX_O_CREAT | BANIX_O_EXCL | BANIX_O_TRUNC |          \
     BANIX_O_APPEND | BANIX_O_AT_END | BANIX_O_NONBLOCK | BANIX_O_DIRECTORY |  \
     BANIX_O_CLOEXEC)

static bool fs_open_flags_ok(uint32_t flags)
{
    if ((flags & ~(uint32_t)FS_OPEN_KNOWN_BITS) != 0u)
        return false;

    /* 低 2 位的访问模式只能是 0/1/2; 3 是非法组合 */
    uint32_t acc = flags & (uint32_t)BANIX_O_ACCMODE;
    return acc == (uint32_t)BANIX_O_RDONLY || acc == (uint32_t)BANIX_O_WRONLY ||
           acc == (uint32_t)BANIX_O_RDWR;
}

/*
 * fd 是否"看着像一个已打开的 fd"。自己的检查保证非法 fd 一定拿到 EBADF
 * (VFS 内部也会查, 这里是双保险且让错误码不依赖 VFS 的实现细节)。
 */
static bool fs_fd_open(uint64_t fd)
{
    if (fd >= (uint64_t)VFS_FD_MAX)
        return false;

    struct fdtable *t = vfs_current_fds();
    if (t == NULL)
        return false;

    return t->files[fd] != NULL;
}

/* 把用户路径拷进内核栈缓冲。返回 0 或负错误码 (EFAULT 等原样透传)。 */
static int fs_copy_path(char *dst, size_t dst_sz, uint64_t upath)
{
    return copy_str_from_user(dst, (const char *)(uintptr_t)upath, dst_sz);
}

/* stat 的 reserved[4] 是 ABI 里的**空洞**, 必须恒为 0: 先清空整个结构体,
   调用后再兜一次 (即使某个文件系统忘了, 用户态也看不到内核垃圾)。 */
static void fs_stat_sanitize(struct banix_stat *st)
{
    st->reserved[0] = 0u;
    st->reserved[1] = 0u;
    st->reserved[2] = 0u;
    st->reserved[3] = 0u;
}

/* ------------------------------------------------------------------ */
/* 号位 8: open                                                        */
/* ------------------------------------------------------------------ */

static long fs_open(uint64_t upath, uint64_t flags, uint64_t mode,
                    uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a3; (void)a4; (void)a5;

    if (flags > 0xffffffffull)
        return BANIX_EINVAL;
    if (!fs_open_flags_ok((uint32_t)flags))
        return BANIX_EINVAL;                    /* 未知位 / 非法访问模式 */

    char path[FS_PATH_MAX];
    int rc = fs_copy_path(path, sizeof path, upath);
    if (rc != BANIX_OK)
        return (long)rc;                        /* EFAULT 等原样透传 */

    int fd = -1;
    rc = vfs_open(path, (uint32_t)flags, (uint32_t)mode, &fd);
    if (rc != BANIX_OK)
        return (long)rc;                        /* ENOENT/EEXIST/... 原样透传 */
    if (fd < 0)
        return BANIX_EBADF;                     /* 防御: VFS 成功却没给 fd */

    return (long)fd;
}

/* ------------------------------------------------------------------ */
/* 号位 9: read  (三态: 普通文件 / 目录 / 管道 —— 全部由 VFS 分派)      */
/* ------------------------------------------------------------------ */

static long fs_read(uint64_t fd, uint64_t ubuf, uint64_t len,
                    uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a3; (void)a4; (void)a5;

    if (!fs_fd_open(fd))
        return BANIX_EBADF;
    if (len > (uint64_t)FS_IO_MAX)
        return BANIX_EINVAL;
    if (len == 0u)
        return 0;

    char kbuf[FS_IO_MAX];

    /*
     * 只转发, 不按类型分派:
     *   普通文件 -> 字节数; 目录 -> sizeof(struct banix_dirent) 整条;
     *   管道 -> 管道语义 (可能阻塞); 控制台 fd 0 -> 同样纯转发。
     */
    long r = vfs_read((int)fd, kbuf, (size_t)len);

    /*
     * !! 先判负, 再判 0 —— 顺序是语义, 不是风格 !!
     * BANIX_EAGAIN(控制台读超时) / EPIPE / EBADF / EISDIR 一律原样返回, 绝不允许
     * 折成 0: 0 表示 EOF, shell 收到就会退出。这里也不做重试循环 (由 shell 决定
     * sched_yield 后重试), 否则会在内核里空转。
     */
    if (r < 0)
        return r;
    if (r == 0)
        return 0;                               /* EOF: 只有 VFS 真的返回 0 才是 */
    if ((uint64_t)r > len)
        return BANIX_EINVAL;                    /* 记录比用户缓冲还大: 不截断 */

    int rc = copy_to_user((void *)(uintptr_t)ubuf, kbuf, (size_t)r);
    if (rc != BANIX_OK)
        return (long)rc;                        /* EFAULT: 一个字节都没写出去 */

    return r;
}

/* ------------------------------------------------------------------ */
/* 号位 10 (与覆盖后的号位 1): write                                   */
/* ------------------------------------------------------------------ */

static long fs_write(uint64_t fd, uint64_t ubuf, uint64_t len,
                     uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a3; (void)a4; (void)a5;

    if (!fs_fd_open(fd))
        return BANIX_EBADF;
    if (len > (uint64_t)FS_IO_MAX)
        return BANIX_EINVAL;
    if (len == 0u)
        return 0;

    char kbuf[FS_IO_MAX];

    /* 先整段拷进内核再写: 用户指针非法时**一个字节都不会出去** */
    int rc = copy_from_user(kbuf, (const void *)(uintptr_t)ubuf, (size_t)len);
    if (rc != BANIX_OK)
        return (long)rc;

    /* 普通文件可能部分写; 控制台字符设备返回全部; 管道可能阻塞。
       这里一律原样透传 (负数 = 错误)。 */
    return vfs_write((int)fd, kbuf, (size_t)len);
}

/* ------------------------------------------------------------------ */
/* 号位 11: close                                                      */
/* ------------------------------------------------------------------ */

static long fs_close(uint64_t fd, uint64_t a1, uint64_t a2,
                     uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;

    if (!fs_fd_open(fd))
        return BANIX_EBADF;

    return (long)vfs_close((int)fd);
}

/* ------------------------------------------------------------------ */
/* 号位 12/13: stat / fstat                                            */
/* ------------------------------------------------------------------ */

/* 把 VFS 填好的 banix_stat 整块交给用户; reserved[4] 一定是 0。 */
static long fs_stat_copy_out(struct banix_stat *st, uint64_t ustat)
{
    fs_stat_sanitize(st);

    int rc = copy_to_user((void *)(uintptr_t)ustat, st, sizeof *st);
    if (rc != BANIX_OK)
        return (long)rc;

    return 0;
}

static long fs_stat(uint64_t upath, uint64_t ustat, uint64_t a2,
                    uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a2; (void)a3; (void)a4; (void)a5;

    char path[FS_PATH_MAX];
    int rc = fs_copy_path(path, sizeof path, upath);
    if (rc != BANIX_OK)
        return (long)rc;

    struct banix_stat st;
    memset(&st, 0, sizeof st);                  /* reserved 先归零 */

    rc = vfs_stat_path(path, &st);
    if (rc != BANIX_OK)
        return (long)rc;                        /* ENOENT/ENOTDIR/... 透传 */

    return fs_stat_copy_out(&st, ustat);
}

static long fs_fstat(uint64_t fd, uint64_t ustat, uint64_t a2,
                     uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a2; (void)a3; (void)a4; (void)a5;

    if (!fs_fd_open(fd))
        return BANIX_EBADF;

    struct banix_stat st;
    memset(&st, 0, sizeof st);

    int rc = vfs_stat_fd((int)fd, &st);
    if (rc != BANIX_OK)
        return (long)rc;

    return fs_stat_copy_out(&st, ustat);
}

/* ------------------------------------------------------------------ */
/* 号位 14: pipe                                                       */
/* ------------------------------------------------------------------ */

/*
 * 把两端装进当前线程的 fd 表。
 *
 * 走 VFS 提供的 vfs_fd_install() (它自己取锁 + 从最低空闲槽分配, 并设置 f->fd):
 * 管道两端不在命名空间里, 走不了 vfs_open, 所以这是唯一正确的"fd 分配路径"。
 *
 * 回滚策略 (不能泄漏 fd、也不能留半张表):
 *   1. 先数空闲槽位: < 2 直接 EMFILE —— 此时**一个对象都还没构造**, 不存在回滚;
 *   2. 读端先装 -> 得到较小的 fd; 写端后装 -> 较大的 fd (符合 fd[0]=读端);
 *   3. 写端装表失败 (预检之后理论上不可达): 先 vfs_close 读端腾出槽位, 再把写端
 *      装进去关掉 —— 两端都不泄漏;
 *   4. copy_to_user 失败: 两端各 vfs_close 一次 —— 用户拿不到 fd 就绝不留在表里。
 * 第 1 步的预检在系统调用门内进行 (IF=0, 中间没有任何阻塞/让出调用, 阶段 5 单核),
 * 所以第 3 步只是防御性代码。
 */
static long fs_pipe(uint64_t ufds, uint64_t a1, uint64_t a2,
                    uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;

    struct fdtable *t = vfs_current_fds();
    if (t == NULL)
        return BANIX_EBADF;                     /* 没有 fd 表就无处安放 */

    uint32_t free_slots = 0;
    for (uint32_t i = 0; i < VFS_FD_MAX; i++)
        if (t->files[i] == NULL)
            free_slots++;
    if (free_slots < 2u)
        return BANIX_EMFILE;

    struct file *rf = NULL;
    struct file *wf = NULL;

    int rc = pipe_create(&rf, &wf);
    if (rc != BANIX_OK)
        return (long)rc;                        /* 契约: 失败时两端都是 NULL */

    if (rf == NULL || wf == NULL) {
        /* 违反冻结契约。把已经给出的那一端装进 fd 表再关掉, 经 VFS 自己的
           释放路径回收, 不泄漏; 两个都为空时无需回收。 */
        int tmp = -1;
        if (rf != NULL && vfs_fd_install(rf, 0u, &tmp) == BANIX_OK)
            (void)vfs_close(tmp);
        if (wf != NULL && vfs_fd_install(wf, 0u, &tmp) == BANIX_OK)
            (void)vfs_close(tmp);
        return BANIX_EINVAL;
    }

    int rfd = -1;
    rc = vfs_fd_install(rf, 0u, &rfd);
    if (rc != BANIX_OK) {
        /* 预检之后不可达 (没有并发能把槽位拿走); 仍然尽力回收两端。 */
        int tmp = -1;
        if (vfs_fd_install(rf, 0u, &tmp) == BANIX_OK)
            (void)vfs_close(tmp);
        if (vfs_fd_install(wf, 0u, &tmp) == BANIX_OK)
            (void)vfs_close(tmp);
        return (long)rc;
    }

    int wfd = -1;
    rc = vfs_fd_install(wf, 0u, &wfd);
    if (rc != BANIX_OK) {
        (void)vfs_close(rfd);                   /* 释放读端, 顺带腾出一个槽位 */
        int tmp = -1;
        if (vfs_fd_install(wf, 0u, &tmp) == BANIX_OK)
            (void)vfs_close(tmp);
        return (long)rc;
    }

    /* fd[0] = 读端 (较小的 fd), fd[1] = 写端 (见 banix/syscall.h) */
    int out[2];
    out[0] = rfd;
    out[1] = wfd;

    rc = copy_to_user((void *)(uintptr_t)ufds, out, sizeof out);
    if (rc != BANIX_OK) {
        /*
         * 装表成功但拷回用户失败: 必须回滚, 否则这对 fd 只存在于内核表里,
         * 用户永远拿不到、也关不掉 = 永久泄漏。走 VFS 自己的 close 路径
         * (清槽位 + 释放 file/inode 引用), 不留半张表。
         */
        (void)vfs_close(rfd);
        (void)vfs_close(wfd);
        return (long)rc;
    }

    return 0;
}

/* ------------------------------------------------------------------ */
/* 号位 15: chdir                                                      */
/* ------------------------------------------------------------------ */

static long fs_chdir(uint64_t upath, uint64_t a1, uint64_t a2,
                     uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;

    char path[FS_PATH_MAX];
    int rc = fs_copy_path(path, sizeof path, upath);
    if (rc != BANIX_OK)
        return (long)rc;

    return (long)vfs_chdir(path);
}

/* ------------------------------------------------------------------ */
/* 号位 16: getcwd                                                     */
/* ------------------------------------------------------------------ */

/*
 * 返回写入长度(**含结尾 NUL**)。
 *
 * 【返回值约定 —— 两边必须一起看, 这是本函数曾经出错的地方】
 *   vfs_getcwd (path.c:337): **成功返回写入长度 (含 NUL, 恒 >= 1)**, 失败返回负错误码。
 *                            **它从不返回 BANIX_OK(0)** —— 0 不是它的成功值。
 *   本函数:                  成功返回长度, 失败返回负错误码。
 * ⇒ 守卫必须按**符号**区分 "负 = 错误 / 非负 = 长度"。写成 `rc != BANIX_OK` 会把
 *   成功的长度 (例如根目录的 2) 当成错误码**提前返回**: 用户缓冲一个字节都没被写,
 *   而系统调用却报成功 (shell 的 `pwd` 因此打印一个空行)。这类"注释说一套、紧跟着的
 *   守卫写死相反前提"的缺陷本阶段已出现多次, 所以这里把约定写在同一个注释里。
 */
static long fs_getcwd(uint64_t ubuf, uint64_t usize, uint64_t a2,
                      uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a2; (void)a3; (void)a4; (void)a5;

    char kb[FS_PATH_MAX];
    memset(kb, 0, sizeof kb);

    int rc = vfs_getcwd(kb, sizeof kb);
    if (rc < 0)
        return (long)rc;                        /* 负错误码透传 (ENAMETOOLONG/EINVAL/...) */

    /*
     * 走到这里 rc >= 0 = 成功。长度**不**直接采信 rc 的数值, 而是现场用 strlen 算
     * (kb 已清零且下面强制补 NUL): 这样即使将来 vfs_getcwd 改成"返回 0 表示成功",
     * 本层拿到的仍是真实长度 —— 被信任的只有**符号**。
     */
    kb[FS_PATH_MAX - 1u] = '\0';                /* 防御: 无论 VFS 怎么写都保证有 NUL */

    size_t wlen = strlen(kb) + 1u;              /* 含 NUL */
    if (usize < (uint64_t)wlen)
        return BANIX_EINVAL;                    /* 缓冲不足: 在拷贝之前判, 绝不写部分 */

    rc = copy_to_user((void *)(uintptr_t)ubuf, kb, wlen);
    if (rc != BANIX_OK)
        return (long)rc;

    return (long)wlen;
}

/* ------------------------------------------------------------------ */
/* 号位 17: lseek                                                      */
/* ------------------------------------------------------------------ */

static long fs_lseek(uint64_t fd, uint64_t off, uint64_t whence,
                     uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a3; (void)a4; (void)a5;

    if (!fs_fd_open(fd))
        return BANIX_EBADF;
    if (whence != (uint64_t)BANIX_SEEK_SET &&
        whence != (uint64_t)BANIX_SEEK_CUR &&
        whence != (uint64_t)BANIX_SEEK_END)
        return BANIX_EINVAL;

    /* 管道/设备的 seek 由 VFS (file->fops->seek) 返回 ESPIPE, 原样透传 */
    return vfs_lseek((int)fd, (long)off, (int)whence);
}

/* ------------------------------------------------------------------ */
/* 号位 18/19/20: unlink / mkdir / rmdir                               */
/* ------------------------------------------------------------------ */

static long fs_unlink(uint64_t upath, uint64_t a1, uint64_t a2,
                      uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;

    char path[FS_PATH_MAX];
    int rc = fs_copy_path(path, sizeof path, upath);
    if (rc != BANIX_OK)
        return (long)rc;

    return (long)vfs_unlink(path);
}

static long fs_mkdir(uint64_t upath, uint64_t mode, uint64_t a2,
                     uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a2; (void)a3; (void)a4; (void)a5;

    char path[FS_PATH_MAX];
    int rc = fs_copy_path(path, sizeof path, upath);
    if (rc != BANIX_OK)
        return (long)rc;

    return (long)vfs_mkdir(path, (uint32_t)mode);
}

static long fs_rmdir(uint64_t upath, uint64_t a1, uint64_t a2,
                     uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;

    char path[FS_PATH_MAX];
    int rc = fs_copy_path(path, sizeof path, upath);
    if (rc != BANIX_OK)
        return (long)rc;

    return (long)vfs_rmdir(path);
}

/* ------------------------------------------------------------------ */
/* 号位 26/27: dup / dup2                                              */
/* ------------------------------------------------------------------ */

/*
 * 校验 + 转发给 VFS (vfs_dup / vfs_dup2)。复制语义 (共享同一个 struct file,
 * file->refcount++, dup2 先关目标槽位, oldfd==newfd 幂等) 全在 VFS 侧, 本层绝不
 * 自己实现 —— 否则两套引用计数规则必然对不上。
 *
 * 错误码归属 (便于排查):
 *   - oldfd 越界 (>= VFS_FD_MAX) / 空槽  -> **本层** EBADF, 不调用 VFS;
 *   - dup2 的 newfd 越界                -> **本层** EBADF (POSIX)。必须在这里拦:
 *     参数是 uint64, 直接 `(int)newfd` 会把 0x1_0000_0000 截成 0, 于是"越界的
 *     newfd"变成"覆盖 fd 0" —— 静默写坏 shell 的标准输入;
 *   - dup 无空闲槽 (VFS_FD_MAX 个都占用) -> **VFS** 的 EMFILE, 原样透传;
 *   - newfd 越界的 VFS 兜底分支          -> **VFS** 的 EINVAL (本层已先拦, 正常
 *     到不了; 但 VFS 若因别的理由返回 EINVAL, 这里同样原样透传)。
 * 失败时目标槽位由 VFS 保证原样不变。
 */
static long fs_dup(uint64_t oldfd, uint64_t a1, uint64_t a2,
                   uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;

    if (!fs_fd_open(oldfd))
        return BANIX_EBADF;

    int newfd = -1;
    int rc = vfs_dup((int)oldfd, &newfd);
    if (rc != BANIX_OK)
        return (long)rc;                        /* EMFILE / EBADF / EINVAL 透传 */
    if (newfd < 0 || newfd >= VFS_FD_MAX)
        return BANIX_EBADF;                     /* 防御: VFS 成功却没给出合法 fd */

    return (long)newfd;
}

static long fs_dup2(uint64_t oldfd, uint64_t newfd, uint64_t a2,
                    uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a2; (void)a3; (void)a4; (void)a5;

    if (!fs_fd_open(oldfd))
        return BANIX_EBADF;
    if (newfd >= (uint64_t)VFS_FD_MAX)
        return BANIX_EBADF;                     /* 含所有超大值: 先拦, 再截断 */

    int rc = vfs_dup2((int)oldfd, (int)newfd);
    if (rc != BANIX_OK)
        return (long)rc;

    /* 成功返回 newfd (POSIX)。oldfd == newfd 时 VFS 是幂等 no-op (不关自己)。 */
    return (long)newfd;
}

/* ------------------------------------------------------------------ */
/* 初始化: 注册号位 8..20 + 26/27, 并覆盖号位 1 的旧 write              */
/* ------------------------------------------------------------------ */

/*
 * 本函数由 kmain 在 syscall_init() **之后**调用一次 (顺序是硬性要求: 这里要覆盖
 * 号位 1)。原型在 kernel/syscall_k.h (冻结头) 里, 这里不再重复声明。
 */

static uint32_t fs_reg(uint32_t nr, syscall_fn_t fn, const char *name)
{
    return (syscall_register(nr, fn, name) == BANIX_OK) ? 1u : 0u;
}

void fs_syscall_init(void)
{
    uint32_t ok = 0;

    ok += fs_reg(BANIX_SYS_open,   fs_open,   "open");
    ok += fs_reg(BANIX_SYS_read,   fs_read,   "read");
    ok += fs_reg(BANIX_SYS_close,  fs_close,  "close");
    ok += fs_reg(BANIX_SYS_stat,   fs_stat,   "stat");
    ok += fs_reg(BANIX_SYS_fstat,  fs_fstat,  "fstat");
    ok += fs_reg(BANIX_SYS_pipe,   fs_pipe,   "pipe");
    ok += fs_reg(BANIX_SYS_chdir,  fs_chdir,  "chdir");
    ok += fs_reg(BANIX_SYS_getcwd, fs_getcwd, "getcwd");
    ok += fs_reg(BANIX_SYS_lseek,  fs_lseek,  "lseek");
    ok += fs_reg(BANIX_SYS_unlink, fs_unlink, "unlink");
    ok += fs_reg(BANIX_SYS_mkdir,  fs_mkdir,  "mkdir");
    ok += fs_reg(BANIX_SYS_rmdir,  fs_rmdir,  "rmdir");
    /* 号位 26/27: shell 的 > / >> 重定向 (把文件 fd 装到 1 号上) */
    ok += fs_reg(BANIX_SYS_dup,    fs_dup,    "dup");
    ok += fs_reg(BANIX_SYS_dup2,   fs_dup2,   "dup2");

    /*
     * **覆盖**阶段 4 的 write —— 号位不变 (BANIX_SYS_write == 1), 语义换成走 VFS:
     * 旧实现只认 fd 1/2 且直接 console_write; 现在 fd 1/2 是控制台字符设备,
     * 经 VFS 才能让重定向/管道生效。syscall_register 允许覆盖, 且这里必须排在
     * syscall_init() 之后。
     *
     * 刻意**不注册号位 10**: 它是永久空洞 (见 syscall.h), 留着让查表为 NULL、
     * 返回 -ENOSYS; 宿主机测试对此有断言。
     */
    ok += fs_reg(BANIX_SYS_write, fs_write, "write");

    kprintf("[fs] syscalls registered=%u "
            "(nr 8..20 + 26/27 dup + nr 1 write override; nr 10 kept as a hole)\n",
            (unsigned)ok);
}
