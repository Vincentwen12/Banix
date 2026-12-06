/*
 * Banix — VFS fd 层 (阶段 5): fd 表 / stdio / open / close / lseek / fcntl。
 *
 * ---------------------------- 本文件的核心不变量 ----------------------------
 *   * fd 表是**每线程一份**的 (挂在 struct kthread 的 fds 字段上), 绝不写成全局
 *     单例 —— 否则阶段 6 的 SYS_spawn 会让父子进程串味。
 *   * 一个 fd 槽位持有 struct file 的一份引用 (file->refcount), 而 struct file
 *     持有 inode 的一份引用 (inode->refcount)。关掉最后一个引用 file 的 fd 时
 *     才回调 fops->close, 再放掉 inode 引用。
 *   * `vfs_fdtable_dup_stdio` 把 0/1/2 的 struct file **复制**一份给目标表, 所以
 *     必须同时 `file->refcount++` **且** `inode->refcount++` —— 目标表有自己的
 *     file 对象, 自然也就要自己那一份 inode 引用。漏掉 inode 的加引,
 *     父进程 destroy 自己的表时就会把子进程还在用的 inode 释放掉。
 *   * `file->offset` **归 fops** (vfs.h 冻结契约): 本文件的 read/seek 转发只做
 *     校验, 绝不推进 offset; open 只按 O_AT_END 设一次初值 (那是打开语义,
 *     不是"替 fops 推进")。O_APPEND 由 fops 处理 (它看得到 f->flags)。
 *   * 绝不在持有 VFS 锁时调用 fops: 管道 read 会睡在 wait_queue 上。所有
 *     fops 调用与对象释放都在锁外做。
 *
 * ---------------------------- 控制台字符设备 ----------------------------
 * fd 0/1/2 接到一个**内建的** VFS_CHR inode 上:
 *   - 写: 走 console_write (串口/帧缓冲广播);
 *   - 读: 走 console_in_getchar() (阶段 6 的行规程/原始字符环), 无输入时按
 *     "有上限的睡眠 + 重新 poll" 等待, 超时返回 **EAGAIN**。
 *     **永远不因为没有输入而返回 0** —— 0 会被 shell 当成 EOF 直接退出。
 * 这个 inode 是单例且 **nlink 恒为 1** (永久链接), 免得最后一个 console fd 关掉
 * 之后被 vfs_reap 回收、留下悬空指针。
 *
 * 注意 buf 的层次: 本文件是**内核内的** fops, 拿到的 buf 已经是内核缓冲, 直接
 * memcpy 即可; 用户态指针的搬运由 fs.c 的 copy_to_user 负责, 这里**不要**重复做。
 */

#include <kernel/vfs.h>

#include <kernel/console.h>
#include <kernel/kheap.h>
#include <kernel/kstring.h>
#include <kernel/sched.h>
#include <kernel/serial.h>     /* serial_rx_poll: vfs_console_readable() 先 poll UART, 不依赖中断 */
#include <kernel/spinlock.h>
#include <kernel/waitqueue.h>

#include <stddef.h>

/* ------------------------------------------------------------------ */
/* 内部接口声明 (其它 .c 提供; 见各文件的说明)                           */
/* ------------------------------------------------------------------ */

uint64_t vfs_lock(void);
void     vfs_unlock(uint64_t flags);

void vfs_inode_mark_linked(struct inode *in);
void vfs_dentry_link(struct dentry *child, struct dentry *parent);
bool vfs_mount_rdonly_dentry(const struct dentry *d);
bool vfs_mount_rdonly_inode(const struct inode *in);

int vfs_path_split(struct dentry *cwd, const char *path,
                   struct dentry **parent_out, char *name, size_t cap);

struct file *vfs_file_alloc(struct inode *in, uint32_t flags);
void         vfs_file_put(struct file *f);   /* 放一份引用; 归零时回调 close 并释放 */

/* ------------------------------------------------------------------ */
/* 控制台字符设备                                                      */
/* ------------------------------------------------------------------ */

static struct inode *g_console_inode;

/*
 * 控制台读的等待策略。
 *
 * 为什么是"分段睡眠 + 重新 poll"而不是一次等满上限: console.h 目前**没有导出**
 * 任何输入等待队列 (console_in_getchar 只提供"取字符/没有就 EAGAIN", 且它内部
 * 会自己 serial_rx_poll 一次)。所以这里用一个**模块私有的 wait_queue**: 没有人会
 * wake 它, 它只作为"让出 CPU 睡一小段"的载体, 醒来后立刻重新 poll。
 * 分段 (每段 10 tick = 100ms) 而不是一次 1000 tick, 是为了让击键最多延迟 100ms
 * 而不是最多 10s。将来 console_in 若导出真正的输入队列, 把私有队列换成它即可,
 * poll 循环本身不用动。
 */
#define CONSOLE_READ_TIMEOUT_TICKS 1000u   /* 一次 read 的总预算 (10s) */
#define CONSOLE_READ_SLICE_TICKS     10u   /* 每段睡眠 (100ms), 醒来重新 poll */

static struct wait_queue g_console_rx_wq = { SPINLOCK_INITIALIZER, NULL };
/* 纯判定 (无副作用): 是否有数据由 console_in_getchar 自己 poll 决定, 所以这里
 * 恒为假 —— 语义是"睡一小段就回来重新 poll"。绝不能在这里调 getchar (它有副作用,
 * 会吃掉字节; waitqueue.h 要求 cond 可重复调用且无副作用)。 */
static int console_rx_cond(void *ctx)
{
    (void)ctx;
    return 0;
}

/*
 * ---- 供 Linux ABI 层的 select/pselect6 使用 (见 linux/linux_syscall.c) ----
 *
 * select 对 tty (fd 0) 的语义是"等输入可读"。参考实现 (BananaOS-Axion
 * table.c:2328-2365) 的做法是"阻塞等到有键, 再把 readfds 的 bit0 置 1", 它的注释
 * 点明了不做的后果: **readline 拿不到可读就认为 tty 失败, bash 打印提示符后立刻退出**。
 *
 * 这里刻意把"判定"与"让出 CPU"分成两个导出, 而不是做成一个阻塞函数:
 * 本文件的 console_rx_cond() 恒为假 (约定: cond 必须可重复调用且无副作用, 不能调会
 * 吃掉字节的 getchar), 所以任何阻塞都只能是"睡一小段再重判"的循环 ——
 * console_dev_read() 走的正是这条路径, 这里复用同一条, 不新造唤醒机制。
 *
 * 【判定的口径】用**整行队列**而不是原始字符环: 我们的控制台有行规程
 * (退格/回显/整行); bash/readline 在提示符处要的就是"一行输入到了"。
 * console_in_pending_lines() 是纯查询, 无副作用。
 * 【已知边界, 别静默踩】原始模式的程序 (vim 之类) 会在没有整行时也要求可读,
 * 那需要接原始环的判空 (console.c 里加一个 console_in_raw_pending());
 * 当前没接 —— 因为会跑到那一步的是 vim, 不在当前目标里。要接就接在那句话上。
 */
/*
 * 规范模式 (ICANON) 下的"半行"余量。
 *
 * tty 的规范模式语义是"一次 read 交付一整行", 而调用方的缓冲可能比行短 (bash 有时
 * 只给 128 字节), 所以取走一部分后剩下的必须留到下一次 read —— 丢掉就是**静默丢
 * 数据**, 表现成 shell 里命令只执行了一半。
 */
static char     g_canon_buf[CONSOLE_LINE_MAX + 1u];
static uint32_t g_canon_len;
static uint32_t g_canon_off;

int vfs_console_readable(void)
{
    serial_rx_poll();                       /* 内部先 poll: 不依赖中断/tick 钩子 */

    /*
     * 判定口径随行规程走:
     *   - 规范模式: 有一整行到齐才算可读 (readline 在提示符处要的就是这个);
     *   - 非规范模式 (raw): 原始环里有字节就可读。**这条是 readline/Python 的必需
     *     项**: PyOS_Readline 先 select(fd0) 再 read, 若按"整行"判定, raw 模式下
     *     永远不可读, 击键要等 10 s 预算耗尽才被处理 (真机症状: 输入重复且延迟)。
     *   - 还有没交付完的半行时也算可读, 否则 select+read 的调用方会漏掉那一段。
     */
    if ((console_in_lflag() & CONSOLE_LFLAG_ICANON) != 0u)
        return (g_canon_off < g_canon_len || console_in_pending_lines() > 0u) ? 1 : 0;

    return console_in_raw_pending() > 0u ? 1 : 0;
}

void vfs_console_rx_wait_slice(uint64_t ticks)
{
    (void)wait_event_timeout(&g_console_rx_wq, console_rx_cond, NULL, ticks);
}

static long console_dev_read(struct file *f, void *buf, size_t n)
{
    if (n == 0)
        return 0;                       /* 真的读 0 字节: 唯一允许返回 0 的情形 */
    if (buf == NULL)
        return BANIX_EINVAL;

    uint64_t waited = 0;
    for (;;) {
        /*
         * ---- 规范模式 (termios ICANON): 一次交付一整行, 行尾带 '\n' ----
         * 行内容由 console_in 的行规程准备好 (退格/回显都在那边), poll_line 交给
         * 我们时是**不含** '\n' 的字符串, 这里补回去 —— tty 的 read 必须带行尾,
         * 否则调用方 (readline 的回退路径、cat、wc) 会把两行粘成一行。
         */
        if ((console_in_lflag() & CONSOLE_LFLAG_ICANON) != 0u) {
            if (g_canon_off >= g_canon_len) {
                const int len = console_in_poll_line(g_canon_buf, sizeof g_canon_buf);
                if (len >= 0) {
                    g_canon_buf[len] = '\n';
                    g_canon_len = (uint32_t)len + 1u;
                    g_canon_off = 0;
                } else if (len != BANIX_EAGAIN) {
                    return len;         /* EINVAL: 行放不下, 与 poll_line 契约一致 */
                }
            }

            if (g_canon_off < g_canon_len) {
                size_t k = (size_t)(g_canon_len - g_canon_off);
                if (k > n)
                    k = n;
                for (size_t i = 0; i < k; i++)
                    ((char *)buf)[i] = g_canon_buf[g_canon_off + i];
                g_canon_off += (uint32_t)k;
                return (long)k;
            }
        } else {
            int c = console_in_getchar();   /* 内部先 serial_rx_poll() */
            if (c >= 0) {
                ((char *)buf)[0] = (char)c;
                return 1;                   /* 一次返回一个字符 (终端语义) */
            }
            if (c != BANIX_EAGAIN)
                return c;                   /* 其它负错误码原样透传 */
        }

        if ((f->flags & BANIX_O_NONBLOCK) != 0)
            return BANIX_EAGAIN;        /* 非阻塞: 一次都不睡 */

        if (waited >= CONSOLE_READ_TIMEOUT_TICKS)
            return BANIX_EAGAIN;        /* 超时: 绝不返回 0 */

        uint64_t slice = CONSOLE_READ_TIMEOUT_TICKS - waited;
        if (slice > CONSOLE_READ_SLICE_TICKS)
            slice = CONSOLE_READ_SLICE_TICKS;

        (void)wait_event_timeout(&g_console_rx_wq, console_rx_cond, NULL, slice);
        waited += slice;
    }
}

static long console_dev_write(struct file *f, const void *buf, size_t n)
{
    (void)f;
    if (buf == NULL && n != 0)
        return BANIX_EINVAL;
    if (n == 0)
        return 0;
    console_write((const char *)buf, n);
    return (long)n;
}

static long console_dev_seek(struct file *f, long off, int whence)
{
    (void)f; (void)off; (void)whence;
    return BANIX_ESPIPE;            /* 字符设备不可定位 */
}

static int console_dev_ioctl(struct file *f, unsigned cmd, void *arg)
{
    (void)f; (void)cmd; (void)arg;
    return BANIX_ENOTTY;
}

static const struct file_ops g_console_fops = {
    .open  = NULL,
    .read  = console_dev_read,
    .write = console_dev_write,
    .close = NULL,
    .seek  = console_dev_seek,
    .ioctl = console_dev_ioctl,
};

/* 懒创建控制台 inode (fd 0/1/2 共用同一个; 永不回收) */
static struct inode *console_inode_get(void)
{
    static spinlock_t console_lock = SPINLOCK_INITIALIZER;

    uint64_t f = spin_lock_irqsave(&console_lock);
    struct inode *in = g_console_inode;
    spin_unlock_irqrestore(&console_lock, f);
    if (in != NULL)
        return in;

    /*
     * 在锁外分配: vfs_inode_alloc 自己会取 VFS 锁, 也可能 kmalloc。
     * 启动期只有 boot 线程会走到这里; 万一并发创建也只是多做一个,
     * 下面用锁内二次检查把多余的那个放掉 (它 nlink==0, 由 vfs_reap 回收)。
     */
    struct inode *fresh = vfs_inode_alloc(VFS_CHR, 0600u, &vfs_empty_inode_ops,
                                          &g_console_fops);
    if (fresh == NULL)
        return NULL;

    /* 永久链接: 保证它永远不会被 vfs_reap 当作垃圾回收 */
    vfs_inode_mark_linked(fresh);

    f = spin_lock_irqsave(&console_lock);
    if (g_console_inode == NULL)
        g_console_inode = fresh;
    in = g_console_inode;
    spin_unlock_irqrestore(&console_lock, f);

    if (fresh != in)
        vfs_inode_put(fresh);

    return in;
}

/* ------------------------------------------------------------------ */
/* fd 表                                                               */
/* ------------------------------------------------------------------ */

static bool fd_valid(int fd)
{
    return fd >= 0 && fd < VFS_FD_MAX;
}

struct fdtable *vfs_current_fds(void)
{
    struct kthread *k = sched_current();
    return (k != NULL) ? k->fds : NULL;
}

struct dentry *vfs_current_cwd(void)
{
    struct kthread *k = sched_current();
    return (k != NULL) ? k->cwd : NULL;
}

int vfs_fdtable_create(struct fdtable **out)
{
    if (out == NULL)
        return BANIX_EINVAL;

    struct fdtable *t = kzalloc(sizeof(*t));
    if (t == NULL)
        return BANIX_ENOMEM;

    *out = t;
    return BANIX_OK;
}

/*
 * 分配一个空闲 fd 槽位 (从 min_fd 起找), 把 f 装进去。
 * 调用方把 file 的那份引用交给表, 本函数不改任何 refcount。
 * 返回 fd (>= 0) 或负错误码。调用方必须持有 VFS 锁。
 */
static int fd_install_locked(struct fdtable *t, struct file *f,
                             uint32_t fd_flags, int min_fd)
{
    for (int i = (min_fd > 0 ? min_fd : 0); i < VFS_FD_MAX; i++) {
        if (t->files[i] == NULL) {
            t->files[i]    = f;
            t->fd_flags[i] = fd_flags;
            f->fd = (uint32_t)i;
            return i;
        }
    }
    return BANIX_EMFILE;
}

int vfs_fdtable_init_stdio(struct fdtable *t)
{
    if (t == NULL)
        return BANIX_EINVAL;

    struct inode *con = console_inode_get();
    if (con == NULL)
        return BANIX_ENOMEM;

    /* 0/1/2 必须都是空的: 已有内容时报告 EBUSY, 绝不覆盖 */
    uint64_t lk = vfs_lock();
    for (int i = 0; i < 3; i++) {
        if (t->files[i] != NULL) {
            vfs_unlock(lk);
            return BANIX_EBUSY;
        }
    }
    vfs_unlock(lk);

    /* 先在锁外把三个 file 建好 (分配可能失败, 失败时不留半个 stdio) */
    struct file *f[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) {
        uint32_t flags = (i == 0) ? BANIX_O_RDONLY : BANIX_O_WRONLY;
        f[i] = vfs_file_alloc(con, flags);
        if (f[i] == NULL) {
            for (int j = 0; j < i; j++)
                vfs_file_put(f[j]);
            return BANIX_ENOMEM;
        }
    }

    lk = vfs_lock();
    for (int i = 0; i < 3; i++)
        (void)fd_install_locked(t, f[i], 0, i);
    vfs_unlock(lk);

    return BANIX_OK;
}

/*
 * fd 表复制的**唯一实现** (dup_stdio 与 clone 共用)。
 *
 * 为什么必须只有一份: 这里的规则是"给每个复制的 fd 各来一份 file 对象, 于是
 * file->refcount++ **且** inode->refcount++"。阶段 6 出现过"同一文件内部两处约定
 * 不一致"的 bug (一处复制对象、一处共享指针), 那种不一致查起来极贵。因此
 * dup_stdio 只是 [0,2] 区间的特例, clone 是全区间的特例, 都在下面这一个循环里。
 *
 *   first..last : 关心的下标区间 (闭区间)
 *   copy_flags  : true  = 按值拷贝 fd_flags (clone)
 *                 false = 区间内 fd_flags 置 0、区间外也一律置 0 (dup_stdio 的契约)
 *
 * 前置条件: dst 必须是一张**全空**的表 (本函数是"给新表初始化"用的)。
 *
 * 失败语义 (fork 的硬要求): 任何一项分配失败都要把**已经复制成功的那些项**回滚
 * —— 把 inode 引用减回去并释放那个副本。注意回滚**绝不能**走 vfs_file_put():
 * 那会在"从未真正打开过"的副本上回调 fops->close(), 而 src 那份还在用它 ——
 * 管道会因此被误判成"写端全关"。所以这里手工做 inode_put + kfree, 只清引用、
 * 不产生任何副作用。
 */
static int fdtable_copy_range(const struct fdtable *src, struct fdtable *dst,
                              int first, int last, bool copy_flags)
{
    if (src == NULL || dst == NULL)
        return BANIX_EINVAL;
    if (first < 0 || last >= VFS_FD_MAX || first > last)
        return BANIX_EINVAL;

    struct file *snap[VFS_FD_MAX];
    uint32_t     flags_snap[VFS_FD_MAX];

    /* 目标表必须全空; 快照 src 的槽位与 fd 标志 (持锁一次取完) */
    uint64_t lk = vfs_lock();
    for (int i = 0; i < VFS_FD_MAX; i++) {
        if (dst->files[i] != NULL) {
            vfs_unlock(lk);
            return BANIX_EBUSY;
        }
    }
    for (int i = 0; i < VFS_FD_MAX; i++) {
        snap[i]       = src->files[i];
        flags_snap[i] = src->fd_flags[i];
    }
    vfs_unlock(lk);

    struct file *copies[VFS_FD_MAX];
    for (int i = 0; i < VFS_FD_MAX; i++)
        copies[i] = NULL;

    /* 锁外分配 (kzalloc 自己会取堆锁; 不在持 VFS 锁时分配) */
    for (int i = first; i <= last; i++) {
        if (snap[i] == NULL)
            continue;

        struct file *nf = kzalloc(sizeof(*nf));
        if (nf == NULL) {
            /* 回滚: 只清引用, 不回调 close (见函数头注释) */
            for (int j = first; j <= last; j++) {
                if (copies[j] != NULL) {
                    vfs_inode_put(copies[j]->inode);
                    kfree(copies[j]);
                }
            }
            return BANIX_ENOMEM;
        }

        *nf = *snap[i];                 /* 按值拷贝: 偏移/标志/priv/fops 都一致 */
        nf->fd       = (uint32_t)i;
        nf->refcount = 1;               /* 目标表持有的一份 */

        /*
         * 双引用契约: 新的 file 对象需要自己那一份 inode 引用。
         * (file->refcount 表示"有多少 fd 指向这个 file 对象", 这里就是 1。)
         */
        vfs_inode_get(nf->inode);

        copies[i] = nf;
    }

    /*
     * ---- 给每个副本补"按 file 对象计"的资源 (fops->clone_ref) ----
     *
     * 位置是刻意的, 而且是本函数唯一正确的那个位置: **所有可能失败的步骤都已经
     * 结束之后**(kzalloc 们), **副本还不可见之前**(还没安装进 dst)。
     *
     * 这样做的两个好处:
     *   1. 失败路径上**不存在**钩子的影响 ⇒ 不需要"把钩子也回滚一遍" —— 回滚与
     *      取用天然对称, 不存在"回滚漏一项"的空间 (见 vfs.h 里 clone_ref 的契约);
     *   2. 钩子自己会取它那把锁 (例如 pipe 的 p->lock), 而这里**不持有 VFS 锁**
     *      —— 守住本文件头那条"绝不在持有 VFS 锁时调用 fops"的纪律。
     *
     * 为什么必须有这一步: 深拷贝会为同一个底层对象造出**多个** `struct file`;
     * 若该对象的计数是按 file 对象记的 (pipe 的 refs/readers/writers), 每个副本各自
     * close 一次就会把它多减 ⇒ 提前 kfree ⇒ 其余副本在已释放的页上取锁 (真机上
     * 表现为单核 IF=0 永久自旋、无 panic)。钩子就是让计数单位与触发者种类一致。
     */
    for (int i = first; i <= last; i++) {
        if (copies[i] == NULL)
            continue;
        if (copies[i]->fops != NULL && copies[i]->fops->clone_ref != NULL)
            copies[i]->fops->clone_ref(snap[i], copies[i]);
    }

    lk = vfs_lock();
    for (int i = 0; i < VFS_FD_MAX; i++) {
        if (i >= first && i <= last) {
            dst->files[i]    = copies[i];
            dst->fd_flags[i] = copy_flags ? flags_snap[i] : 0u;
        } else {
            /* 区间外: dup_stdio 的契约是"其余槽位 NULL, fd_flags 一律 0"
             * (槽位本来就必须是空的, 这里只把标志清干净) */
            dst->fd_flags[i] = 0u;
        }
    }
    vfs_unlock(lk);

    return BANIX_OK;
}

/*
 * 把 src 的 0/1/2 **复制**到 dst; 其余槽位一律 NULL, fd_flags 一律 0。
 *
 * "复制"的语义: dst 得到**自己的 struct file 对象** (从 src 的那份按值拷贝,
 * 偏移/标志随之一致), 因此必须 file->refcount++ 且 inode->refcount++。
 * 这样父表 destroy 释放的是父自己的 file 对象, 子表仍然可用。
 *
 * (spawn 用: 只继承 0/1/2 —— 只把公共部分写一遍的原则见 fdtable_copy_range。)
 */
int vfs_fdtable_dup_stdio(const struct fdtable *src, struct fdtable *dst)
{
    return fdtable_copy_range(src, dst, 0, 2, false);
}

/*
 * 把 src 的**全部** fd 复制到 dst (fork 用; vfs.h 的契约见那里的注释)。
 *
 * 与 dup_stdio 的差别只有两点: 区间是全部 0..VFS_FD_MAX-1, 且 fd_flags 按值拷贝
 * (dup_stdio 恒 0)。**列表里没有任何一项是"共享指针"** —— 每个 fd 都是一个独立的
 * struct file 副本, 这正是"父表 destroy 不影响子表"的根据。
 *
 * 这是 fork 与 spawn 的关键区别: spawn 只继承 0/1/2, fork 继承全部 (POSIX),
 * 于是 shell 的 `|` 能靠 fork 后 dup2 搭起来。
 */
int vfs_fdtable_clone(const struct fdtable *src, struct fdtable *dst)
{
    return fdtable_copy_range(src, dst, 0, VFS_FD_MAX - 1, true);
}

int vfs_fdtable_close_cloexec(struct fdtable *t)
{
    if (t == NULL)
        return BANIX_EINVAL;

    struct file *doomed[VFS_FD_MAX];
    for (int i = 0; i < VFS_FD_MAX; i++)
        doomed[i] = NULL;

    uint64_t lk = vfs_lock();
    for (int i = 0; i < VFS_FD_MAX; i++) {
        if (t->files[i] != NULL && (t->fd_flags[i] & BANIX_FD_CLOEXEC) != 0) {
            doomed[i] = t->files[i];
            t->files[i]    = NULL;
            t->fd_flags[i] = 0;
        }
    }
    vfs_unlock(lk);

    /* 锁外释放: fops->close 可能阻塞 (例如管道唤醒对端) */
    for (int i = 0; i < VFS_FD_MAX; i++) {
        if (doomed[i] != NULL)
            vfs_file_put(doomed[i]);
    }
    return BANIX_OK;
}

void vfs_fdtable_destroy(struct fdtable *t)
{
    if (t == NULL)
        return;

    struct file *doomed[VFS_FD_MAX];
    uint64_t lk = vfs_lock();
    for (int i = 0; i < VFS_FD_MAX; i++) {
        doomed[i] = t->files[i];
        t->files[i]    = NULL;
        t->fd_flags[i] = 0;
    }
    vfs_unlock(lk);

    for (int i = 0; i < VFS_FD_MAX; i++) {
        if (doomed[i] != NULL)
            vfs_file_put(doomed[i]);
    }

    kfree(t);
}

/* ------------------------------------------------------------------ */
/* open / close / lseek / fcntl                                        */
/* ------------------------------------------------------------------ */

int vfs_open(const char *path, uint32_t flags, uint32_t mode, int *out_fd)
{
    if (path == NULL || out_fd == NULL)
        return BANIX_EINVAL;

    struct fdtable *t = vfs_current_fds();
    if (t == NULL)
        return BANIX_EBADF;

    struct dentry *cwd = vfs_current_cwd();
    struct dentry *d   = NULL;

    int rc = vfs_lookup_at(cwd, path, &d);
    bool existed = (rc == BANIX_OK);

    if (existed && (flags & BANIX_O_EXCL) != 0) {
        vfs_dentry_put(d);
        return BANIX_EEXIST;
    }

    if (!existed) {
        if (rc != BANIX_ENOENT)
            return rc;
        if ((flags & BANIX_O_CREAT) == 0)
            return rc;                  /* 不存在又没要求创建 -> ENOENT */

        char name[VFS_NAME_MAX + 1];
        struct dentry *parent = NULL;
        rc = vfs_path_split(cwd, path, &parent, name, sizeof(name));
        if (rc != BANIX_OK)
            return rc;

        if (!BANIX_S_ISDIR(parent->inode->type)) {
            vfs_dentry_put(parent);
            return BANIX_ENOTDIR;
        }
        if (vfs_mount_rdonly_dentry(parent)) {
            vfs_dentry_put(parent);
            return BANIX_EROFS;
        }
        if (parent->inode->iops == NULL || parent->inode->iops->create == NULL) {
            vfs_dentry_put(parent);
            return BANIX_ENOSYS;
        }

        rc = parent->inode->iops->create(parent->inode, name, mode, &d);
        if (rc == BANIX_OK && d != NULL) {
            /*
             * 新建目录项: 挂链归 VFS (fs 侧 parent 留 NULL), 并保证 nlink >= 1。
             *
             * fs 返回的 dentry 自带的那一份引用归**目录树**; 本函数自己要用它,
             * 所以必须再取一份 —— 末尾统一的 vfs_dentry_put(d) 放掉的是这一份。
             * 漏掉这一步就会把树的引用吃掉, 之后 detach 时出现 refcount underflow。
             */
            vfs_dentry_link(d, parent);
            vfs_inode_mark_linked(d->inode);
            vfs_dentry_get(d);
        }
        vfs_dentry_put(parent);

        if (rc != BANIX_OK)
            return rc;
        if (d == NULL)
            return BANIX_ENOENT;
    }

    struct inode *in = d->inode;
    bool is_dir   = BANIX_S_ISDIR(in->type);
    bool want_dir = (flags & BANIX_O_DIRECTORY) != 0;
    bool writable = ((flags & BANIX_O_ACCMODE) != BANIX_O_RDONLY);

    if (want_dir && !is_dir) {
        vfs_dentry_put(d);
        return BANIX_ENOTDIR;
    }
    /*
     * 以写方式打开目录 -> EISDIR。这是 open 时的**元数据**检查, 不是数据通路的
     * 类型分派: 数据通路一律走 fops, VFS 不按 inode 类型分派 read/write。
     */
    if (is_dir && writable) {
        vfs_dentry_put(d);
        return BANIX_EISDIR;
    }
    if (writable && vfs_mount_rdonly_inode(in)) {
        vfs_dentry_put(d);
        return BANIX_EROFS;
    }

    /*
     * O_CLOEXEC 是 **fd 级** 标志 (存在 fd_flags 里, 由 SYS_exec 清理),
     * 不属于文件状态标志 —— 所以不进 file->flags, 否则 F_GETFL 会把它报出来,
     * 用户态会看到一个并不存在的 "打开标志"。
     */
    uint32_t file_flags = flags & ~BANIX_O_CLOEXEC;

    struct file *f = vfs_file_alloc(in, file_flags);
    if (f == NULL) {
        vfs_dentry_put(d);
        return BANIX_ENOMEM;
    }

    /* 打开即定位到末尾 (只影响初始偏移; 与 O_APPEND 的"每次写都到末尾"不同) */
    if ((file_flags & BANIX_O_AT_END) != 0)
        f->offset = in->size;

    if (f->fops != NULL && f->fops->open != NULL) {
        rc = f->fops->open(in, f);
        if (rc != BANIX_OK) {
            vfs_file_put(f);
            vfs_dentry_put(d);
            return rc;
        }
    }

    uint32_t fd_flags = ((flags & BANIX_O_CLOEXEC) != 0) ? BANIX_FD_CLOEXEC : 0u;

    uint64_t lk = vfs_lock();
    int fd = fd_install_locked(t, f, fd_flags, 0);
    vfs_unlock(lk);

    if (fd < 0) {
        /* 装表失败 (EMFILE): 把刚建的 file 完整放掉, 不留半开状态 */
        vfs_file_put(f);
        vfs_dentry_put(d);
        return fd;
    }

    *out_fd = fd;
    vfs_dentry_put(d);
    return BANIX_OK;
}

/*
 * 把一个已经构造好的 struct file 装进当前线程的 fd 表。
 *
 * 供 SYS_pipe (阶段 5 的 fs.c) 使用: 管道两端不在文件系统命名空间里, 走不了
 * vfs_open。**调用方把自己那份 file 引用交给表** (本函数不加引用)。
 * vfs.h 里没有这一项, 是 VFS 额外提供的内部入口 (见交付说明)。
 */
int vfs_fd_install(struct file *f, uint32_t fd_flags, int *out_fd)
{
    if (f == NULL || out_fd == NULL)
        return BANIX_EINVAL;

    struct fdtable *t = vfs_current_fds();
    if (t == NULL)
        return BANIX_EBADF;

    uint64_t lk = vfs_lock();
    int fd = fd_install_locked(t, f, fd_flags, 0);
    vfs_unlock(lk);

    if (fd < 0)
        return fd;
    *out_fd = fd;
    return BANIX_OK;
}

/* ------------------------------------------------------------------ */
/* dup / dup2 (SYS_dup / SYS_dup2 的 VFS 侧)                           */
/*                                                                     */
/* 两者都是**共享同一个 struct file** (不是像 dup_stdio 那样复制对象):   */
/* 于是 file->refcount++, 关掉其中一个不会让另一个失效, 偏移也是共享的 —— */
/* 这正是 UNIX 的语义。                                                 */
/* ------------------------------------------------------------------ */

int vfs_dup(int oldfd, int *out_newfd)
{
    if (out_newfd == NULL)
        return BANIX_EINVAL;

    struct fdtable *t = vfs_current_fds();
    if (t == NULL || !fd_valid(oldfd))
        return BANIX_EBADF;

    uint64_t lk = vfs_lock();
    struct file *f = t->files[oldfd];
    if (f == NULL) {
        vfs_unlock(lk);
        return BANIX_EBADF;
    }

    /* 取当前最小的空闲槽位。失败时 fd_install_locked 不改动任何槽位 —— 零副作用 */
    int nfd = fd_install_locked(t, f, 0, 0);
    if (nfd >= 0)
        f->refcount++;                  /* 只有在真的装进表之后才加引用 */
    vfs_unlock(lk);

    if (nfd < 0)
        return nfd;                     /* BANIX_EMFILE; *out_newfd 不变 */
    *out_newfd = nfd;
    return BANIX_OK;
}

/*
 * dup2: 把 oldfd 复制到指定的 newfd 上。
 *
 * "newfd 已打开则先关掉它"的失败处理 (本实现刻意避开这个两难):
 *   不做"先 close(newfd) 再 install"两步, 而是**先把 newfd 指向 oldfd 的 file
 *   (refcount++) 并解锁, 再在锁外放掉原来那个对象的引用**。
 *   理由: 关闭旧对象走 vfs_file_put -> fops->close, 它可能阻塞 (管道要唤醒对端),
 *   因此必须在锁外做; 而"先关后装"一旦中途出问题就会留下半个表。
 *   本顺序下: 只要 oldfd 合法, 结果一定是确定的 —— 旧对象必然被放掉一次, newfd
 *   必然指向 oldfd 的对象。fops->close 的返回值按 vfs.h 的释放路径语义**忽略**
 *   (关闭不应失败, 也不允许让 dup2 半途而废)。
 *   注意 victim == f 的情形 (newfd 早就和 oldfd 共享同一个 file): 加一次再放一次,
 *   净额不变, 结果仍然正确。
 */
int vfs_dup2(int oldfd, int newfd)
{
    if (!fd_valid(newfd))
        return BANIX_EINVAL;            /* newfd 越界 */

    struct fdtable *t = vfs_current_fds();
    if (t == NULL || !fd_valid(oldfd))
        return BANIX_EBADF;

    uint64_t lk = vfs_lock();
    struct file *f = t->files[oldfd];
    if (f == NULL) {
        vfs_unlock(lk);
        return BANIX_EBADF;
    }

    if (oldfd == newfd) {
        vfs_unlock(lk);
        return BANIX_OK;                /* UNIX 语义: 幂等, 绝不自己关掉自己 */
    }

    struct file *victim = t->files[newfd];
    t->files[newfd]    = f;
    t->fd_flags[newfd] = 0;             /* dup 出来的 fd 不带 FD_CLOEXEC */
    f->refcount++;
    vfs_unlock(lk);

    /* 锁外放掉旧对象 (可能回调 fops->close 并阻塞) */
    if (victim != NULL)
        vfs_file_put(victim);

    return BANIX_OK;
}

int vfs_close(int fd)
{
    struct fdtable *t = vfs_current_fds();
    if (t == NULL || !fd_valid(fd))
        return BANIX_EBADF;

    uint64_t lk = vfs_lock();
    struct file *f = t->files[fd];
    if (f == NULL) {
        vfs_unlock(lk);
        return BANIX_EBADF;
    }
    t->files[fd]    = NULL;
    t->fd_flags[fd] = 0;
    vfs_unlock(lk);

    /* 锁外释放: 最后一个引用时回调 fops->close (可能阻塞, 例如管道) */
    vfs_file_put(f);
    return BANIX_OK;
}

long vfs_lseek(int fd, long off, int whence)
{
    struct fdtable *t = vfs_current_fds();
    if (t == NULL || !fd_valid(fd))
        return BANIX_EBADF;

    struct file *f = t->files[fd];
    if (f == NULL)
        return BANIX_EBADF;

    /* offset 归 fops: VFS 只转发, 绝不自己改 f->offset */
    if (f->fops == NULL || f->fops->seek == NULL)
        return BANIX_ESPIPE;
    return f->fops->seek(f, off, whence);
}

int vfs_fcntl(int fd, int cmd, long arg)
{
    struct fdtable *t = vfs_current_fds();
    if (t == NULL || !fd_valid(fd))
        return BANIX_EBADF;

    struct file *f = t->files[fd];
    if (f == NULL)
        return BANIX_EBADF;

    switch (cmd) {
    case BANIX_F_GETFD:
        return (int)t->fd_flags[fd];

    case BANIX_F_SETFD:
        if ((arg & ~(long)BANIX_FD_CLOEXEC) != 0)
            return BANIX_EINVAL;
        t->fd_flags[fd] = (uint32_t)arg & BANIX_FD_CLOEXEC;
        return BANIX_OK;

    case BANIX_F_GETFL:
        return (int)f->flags;

    case BANIX_F_SETFL: {
        /* 只允许改这两个运行时标志; 访问模式由 open 决定, 不在这里改 */
        const uint32_t allowed = BANIX_O_APPEND | BANIX_O_NONBLOCK;
        if (((uint32_t)arg & ~allowed) != 0)
            return BANIX_EINVAL;
        f->flags = (f->flags & ~allowed) | ((uint32_t)arg & allowed);
        return BANIX_OK;
    }

    case BANIX_F_DUPFD: {
        if (arg < 0 || arg >= VFS_FD_MAX)
            return BANIX_EINVAL;

        uint64_t lk = vfs_lock();
        int nfd = fd_install_locked(t, f, 0, (int)arg);
        if (nfd >= 0) {
            /*
             * dup 是**共享同一个 file 对象** (偏移也共享), 所以只加 file 的引用;
             * inode 的引用仍由这一个 file 对象代表, 不再重复计。
             */
            f->refcount++;
        }
        vfs_unlock(lk);

        return nfd;
    }

    default:
        return BANIX_EINVAL;
    }
}
