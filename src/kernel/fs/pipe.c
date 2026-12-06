/*
 * Banix — 匿名管道实现 (阶段 5)
 *
 * 结构: 一个 VFS_PIPE inode + 两个 struct file (读端/写端), 两端各自的 fops
 * 覆盖 inode 的 fops —— vfs.h 里 "file->fops 优先" 正是为管道准备的。
 *
 * 数据: 4096 字节环形缓冲 (head = 读位置, len = 当前字节数), 一把自旋锁保护
 * 头尾/长度/两个引用计数。**持有它时绝不调用 wait_event_timeout** (那会睡),
 * 每个阻塞点都是"锁内判定 -> 解锁 -> wait_event_timeout -> 重新判定"。
 *
 * 阻塞: 复用阶段 3 的真睡眠 (wait_queue + 调度器)。两个队列:
 *   rd_wq: 读端等"非空"(或写者全关 -> EOF);
 *   wr_wq: 写端等"有空间"(或读者全关 -> EPIPE)。
 * 成功读 -> 唤醒 wr_wq; 成功写 -> 唤醒 rd_wq; 关写端 -> 唤醒 rd_wq;
 * 关读端 -> 唤醒 wr_wq。**后两条是最容易漏、后果最重的**: 漏了对端会永久挂起。
 *
 * 生命周期 (与 vfs.h 的延迟删除配合):
 *   - inode->nlink 恒 0: 管道不占目录项, 也没有名字。刻意**不用**合成值 ——
 *     合成 1 会让 VFS 以为还有名字指向它, 延迟删除就永远不触发。
 *   - inode 的 refcount 由两个 file 各持一份 (alloc + 一次 get), 因此只有两端都被
 *     vfs_close 关掉之后 inode 才会被释放。
 *   - 管道对象 (含环形缓冲) 有一个自己的引用计数 refs:
 *         建好时 = 2 (两个打开端), 每个端关闭时 -1;
 *         每次进入 read/write 再 +1 (临时引用), 返回前 -1。
 *     于是 refs 归零 = "两端都关了, 而且没有正在阻塞的操作" -> 才可以 kfree。
 *     临时引用是必须的: 若读者正睡在 rd_wq 上时写端关闭并把它唤醒, 而另一端也已关闭,
 *     没有临时引用就会在读者还踩着 rd_wq 的时候把整个管道释放掉 (use-after-free)。
 *   - struct file 不归 pipe.c 释放: 那是 VFS (vfs_close) 的职责; 本文件只提供
 *     file_ops.close 钩子 (递减端计数 + 唤醒对端)。
 */

#include <stddef.h>
#include <stdint.h>

#include <banix/error.h>
#include <banix/fcntl.h>

#include <kernel/fs/pipe.h>
#include <kernel/kheap.h>
#include <kernel/kstring.h>      /* memcpy */
#include <kernel/panic.h>        /* pipe_unref 的"计数单位"不变式断言 */
#include <kernel/spinlock.h>
#include <kernel/vfs.h>
#include <kernel/waitqueue.h>

/* ------------------------------- 对象 ------------------------------- */

struct pipe {
    spinlock_t        lock;              /* 保护下面所有字段 */
    struct wait_queue rd_wq;             /* 读端等非空 */
    struct wait_queue wr_wq;             /* 写端等有空间 */
    uint8_t           buf[PIPE_BUF_SIZE];
    size_t            head;              /* 读位置 (0..PIPE_BUF_SIZE-1) */
    size_t            len;               /* 当前可读字节数 (0..PIPE_BUF_SIZE) */
    int               readers;           /* 仍打开的读端数 */
    int               writers;           /* 仍打开的写端数 */
    int               refs;              /* 生命周期引用, 见文件头 */
};

/* 两个方向各自的 fops (在 inode 上会被 file->fops 覆盖) */
static const struct file_ops g_pipe_read_fops;
static const struct file_ops g_pipe_write_fops;

static int pipe_file_is_writer(const struct file *f)
{
    return f->fops == &g_pipe_write_fops;
}

/* ------------------------------- 生命周期引用 ------------------------------- */

static void pipe_ref(struct pipe *p)
{
    uint64_t fl = spin_lock_irqsave(&p->lock);
    p->refs++;
    spin_unlock_irqrestore(&p->lock, fl);
}

/* 调用方必须自己持有一份引用 (否则 p 可能已被释放) */
static void pipe_unref(struct pipe *p)
{
    uint64_t fl = spin_lock_irqsave(&p->lock);
    int before = p->refs;
    int zero   = (--p->refs == 0);
    spin_unlock_irqrestore(&p->lock, fl);

    /*
     * 不变式断言: **递减者的种类必须与计数的单位一致**。
     *
     * 本对象的三张计数 (refs/readers/writers) 都是"按 file 对象"递减的 —— 每个
     * `struct file` 关闭时各走一次 pipe_close。而 fd 表**深拷贝** (fork 的
     * vfs_fdtable_clone / spawn 的 dup_stdio) 会给同一个 pipe 造出**多个** file;
     * 只要漏掉"给副本补一份引用"(fops->clone_ref), 计数就会提前归零 ⇒ kfree(p)
     * ⇒ 其余副本在**已释放的页**上取锁 ⇒ 单核 IF=0 永久自旋、无 panic、日志冻结
     * (真机 RIP=spin_lock_irqsave+0x28 / HLT=0 就是这么来的)。
     *
     * 这里把"多减"变成一条**命名明确**的 panic: 同样的根因, 从"无线索的自旋"变成
     * "一眼看到计数单位错了"。宁可明确死, 不要静默转。
     */
    if (before <= 0)
        panic("pipe: refs underflow (before=%d): 计数单位与释放者种类不一致 "
              "—— fd 表复制时漏了 fops->clone_ref?", before);

    if (zero)
        kfree(p);               /* 最后一个持有者: 环形缓冲与对象一起走 */
}

/*
 * fd 表复制钩子 (vfs.h 的 file_ops.clone_ref) —— 本函数是本 bug 的**根因修复**。
 *
 * 契约 (见 vfs.h): 在副本造好、且所有可能失败的步骤都结束之后调用, 不允许失败。
 * 这里要做**三件事**, 因为 refs / readers / writers 是同一个记账错误的三个面
 * (谁漏了谁就会提前归零: refs ⇒ 提前 kfree + 在已释放的页上取锁; readers/writers
 *  ⇒ 假 EOF / 假 EPIPE):
 *   1. refs++          (生命周期: 多了一个会 close 的 file 对象)
 *   2. readers++/writers++  (端数: 按**副本自己的方向**算, 与 pipe_close 严格成对)
 * 三件都在 p->lock 内完成 —— 与 pipe_ref/pipe_close 的纪律一致。
 */
static void pipe_clone_ref(struct file *src, struct file *dst)
{
    (void)src;                          /* 方向取 dst: 副本的 fops/flags 是 src 的副本 */

    if (src == NULL || dst == NULL)
        return;

    struct pipe *p = (struct pipe *)dst->priv;
    if (p == NULL)
        return;                         /* 已经关过 (priv 置 NULL) */

    uint64_t fl = spin_lock_irqsave(&p->lock);
    p->refs++;
    if (pipe_file_is_writer(dst))
        p->writers++;
    else
        p->readers++;
    spin_unlock_irqrestore(&p->lock, fl);
}

/* ------------------------------- 等待条件 ------------------------------- */

/* 可读: 有数据, 或者写者已经全关 (后者让读端醒来看到 EOF, 而不是白等到超时) */
static int pipe_readable(void *ctx)
{
    struct pipe *p = (struct pipe *)ctx;
    uint64_t fl = spin_lock_irqsave(&p->lock);
    int ok = (p->len > 0u) || (p->writers == 0);
    spin_unlock_irqrestore(&p->lock, fl);
    return ok;
}

/* 可写: 有空间, 或者读者已经全关 (后者让写端醒来拿到 EPIPE) */
static int pipe_writable(void *ctx)
{
    struct pipe *p = (struct pipe *)ctx;
    uint64_t fl = spin_lock_irqsave(&p->lock);
    int ok = (p->len < PIPE_BUF_SIZE) || (p->readers == 0);
    spin_unlock_irqrestore(&p->lock, fl);
    return ok;
}

/* ------------------------------- 读 / 写核心 ------------------------------- */

/* 调用方已持临时引用; 返回字节数(>=0) 或负错误码 */
static long pipe_read_impl(struct pipe *p, void *buf, size_t n, int nonblock)
{
    if (buf == NULL)
        return BANIX_EINVAL;
    if (n == 0u)
        return 0;

    for (;;) {
        uint64_t fl = spin_lock_irqsave(&p->lock);

        if (p->len > 0u) {
            size_t take = (n < p->len) ? n : p->len;
            size_t first = PIPE_BUF_SIZE - p->head;     /* 到环尾的连续长度 */
            if (first > take)
                first = take;

            memcpy(buf, p->buf + p->head, first);
            if (take > first)
                memcpy((uint8_t *)buf + first, p->buf, take - first);

            p->head = (p->head + take) % PIPE_BUF_SIZE;
            p->len -= take;

            spin_unlock_irqrestore(&p->lock, fl);

            wait_queue_wake_all(&p->wr_wq);             /* 有空位了 -> 唤醒写端 */
            return (long)take;                          /* 部分读 */
        }

        if (p->writers == 0) {                          /* 写者全关: EOF */
            spin_unlock_irqrestore(&p->lock, fl);
            return 0;
        }

        if (nonblock) {
            spin_unlock_irqrestore(&p->lock, fl);
            return BANIX_EAGAIN;
        }

        /* 阻塞前**必须**解锁: wait_event_timeout 会睡 (拿锁睡 = 自死锁) */
        spin_unlock_irqrestore(&p->lock, fl);

        if (wait_event_timeout(&p->rd_wq, pipe_readable, p, PIPE_WAIT_TIMEOUT_TICKS) == 0)
            return BANIX_EAGAIN;                        /* 超时 */
        /* 醒来重新判定 (可能拿到数据, 也可能是 EOF) */
    }
}

/* 调用方已持临时引用; 返回字节数(>=0) 或负错误码 */
static long pipe_write_impl(struct pipe *p, const void *buf, size_t n, int nonblock)
{
    if (buf == NULL)
        return BANIX_EINVAL;
    if (n == 0u)
        return 0;

    for (;;) {
        uint64_t fl = spin_lock_irqsave(&p->lock);

        /* 读者全关的判定**先于**空间判定: 没人接的写入必须是 EPIPE */
        if (p->readers == 0) {
            spin_unlock_irqrestore(&p->lock, fl);
            return BANIX_EPIPE;
        }

        if (p->len < PIPE_BUF_SIZE) {
            size_t space = PIPE_BUF_SIZE - p->len;
            size_t put = (n < space) ? n : space;       /* 部分写 */
            size_t tail = (p->head + p->len) % PIPE_BUF_SIZE;
            size_t first = PIPE_BUF_SIZE - tail;        /* 到环尾的连续空间 */
            if (first > put)
                first = put;

            memcpy(p->buf + tail, buf, first);
            if (put > first)
                memcpy(p->buf, (const uint8_t *)buf + first, put - first);

            p->len += put;

            spin_unlock_irqrestore(&p->lock, fl);

            wait_queue_wake_all(&p->rd_wq);             /* 有数据了 -> 唤醒读端 */
            return (long)put;                           /* 部分写 */
        }

        if (nonblock) {
            spin_unlock_irqrestore(&p->lock, fl);
            return BANIX_EAGAIN;
        }

        spin_unlock_irqrestore(&p->lock, fl);           /* 先解锁再睡 */

        if (wait_event_timeout(&p->wr_wq, pipe_writable, p, PIPE_WAIT_TIMEOUT_TICKS) == 0)
            return BANIX_EAGAIN;                        /* 超时 */
    }
}

/* ------------------------------- file_ops ------------------------------- */

static long pipe_read(struct file *f, void *buf, size_t n)
{
    struct pipe *p = (struct pipe *)f->priv;
    if (p == NULL)
        return BANIX_EBADF;
    if (pipe_file_is_writer(f))
        return BANIX_EBADF;                             /* 写端不能读 */

    int nonblock = (f->flags & BANIX_O_NONBLOCK) != 0u;

    /* 进入操作就持一份临时引用: 即使两端随后被关闭, p 也活到本次调用返回 */
    pipe_ref(p);
    long rc = pipe_read_impl(p, buf, n, nonblock);
    pipe_unref(p);                                      /* 可能在此释放 p, 之后不得再碰 */
    return rc;
}

static long pipe_write(struct file *f, const void *buf, size_t n)
{
    struct pipe *p = (struct pipe *)f->priv;
    if (p == NULL)
        return BANIX_EBADF;
    if (!pipe_file_is_writer(f))
        return BANIX_EBADF;                             /* 读端不能写 */

    int nonblock = (f->flags & BANIX_O_NONBLOCK) != 0u;

    pipe_ref(p);
    long rc = pipe_write_impl(p, buf, n, nonblock);
    pipe_unref(p);
    return rc;
}

static long pipe_seek(struct file *f, long off, int whence)
{
    (void)f; (void)off; (void)whence;
    return BANIX_ESPIPE;                                /* 管道不可定位 */
}

static int pipe_ioctl(struct file *f, unsigned cmd, void *arg)
{
    (void)f; (void)cmd; (void)arg;
    return BANIX_ENOTTY;
}

/*
 * 关闭一端。必须做两件事 (缺一不可):
 *   1. 递减本方向的打开计数;
 *   2. **唤醒对端** —— 最后一个写者关闭要让读端看到 EOF; 最后一个读者关闭要让写端
 *      立刻拿到 EPIPE。漏掉第 2 步对端会一直睡到超时 (表现为"程序莫名卡 10 秒")。
 * 幂等: 关过之后 f->priv 置 NULL, 重复调用直接返回。
 */
static int pipe_close(struct inode *in, struct file *f)
{
    (void)in;

    struct pipe *p = (struct pipe *)f->priv;
    if (p == NULL)
        return BANIX_OK;                                /* 已经关过 */

    f->priv = NULL;
    int is_writer = pipe_file_is_writer(f);

    uint64_t fl = spin_lock_irqsave(&p->lock);
    if (is_writer) {
        if (p->writers > 0)
            p->writers--;
    } else {
        if (p->readers > 0)
            p->readers--;
    }
    spin_unlock_irqrestore(&p->lock, fl);

    /* 锁外唤醒: wait_queue_wake_all 自己取 wq->lock, 而且唤醒 hook 可能取调度器锁 */
    if (is_writer)
        wait_queue_wake_all(&p->rd_wq);                 /* 关写端 -> 读端 EOF */
    else
        wait_queue_wake_all(&p->wr_wq);                 /* 关读端 -> 写端 EPIPE */

    pipe_unref(p);                                      /* 本端持有的生命周期引用 */
    return BANIX_OK;
}

/* ------------------------------- fops 表 ------------------------------- */

static const struct file_ops g_pipe_read_fops = {
    .open  = NULL,                 /* 管道端由 pipe_create 直接造出来, 不走 open */
    .read  = pipe_read,
    .write = pipe_write,           /* 方向检查在里面返回 EBADF */
    .close = pipe_close,
    .seek  = pipe_seek,
    .ioctl = pipe_ioctl,
    .clone_ref = pipe_clone_ref,   /* fd 表深拷贝时给副本补一份引用 (见该函数注释) */
};

static const struct file_ops g_pipe_write_fops = {
    .open  = NULL,
    .read  = pipe_read,
    .write = pipe_write,
    .close = pipe_close,
    .seek  = pipe_seek,
    .ioctl = pipe_ioctl,
    .clone_ref = pipe_clone_ref,
};

/* 管道 inode 不支持任何元数据/目录操作 (lookup/create/unlink/... 全 NULL -> ENOSYS) */

/* ------------------------------- 创建 ------------------------------- */

int pipe_create(struct file **read_end, struct file **write_end)
{
    if (read_end == NULL || write_end == NULL)
        return BANIX_EINVAL;

    *read_end = NULL;
    *write_end = NULL;

    struct pipe *p = kzalloc(sizeof *p);
    if (p == NULL)
        return BANIX_ENOMEM;

    spin_lock_init(&p->lock);
    wait_queue_init(&p->rd_wq);
    wait_queue_init(&p->wr_wq);
    p->head = 0;
    p->len = 0;
    p->readers = 1;
    p->writers = 1;
    p->refs = 2;                    /* 两个打开端各持一份 */

    struct inode *in = vfs_inode_alloc(VFS_PIPE, 0600u, &vfs_empty_inode_ops,
                                      &g_pipe_read_fops);
    if (in == NULL) {
        kfree(p);
        return BANIX_ENOMEM;
    }
    in->priv  = p;
    in->nlink = 0;                  /* 管道不占目录项 (见文件头说明) */
    in->size  = 0;

    struct file *rf = kzalloc(sizeof *rf);
    struct file *wf = kzalloc(sizeof *wf);
    if (rf == NULL || wf == NULL) {
        kfree(rf);
        kfree(wf);
        in->priv = NULL;
        vfs_inode_put(in);          /* 还没把 inode 交给任何 file */
        kfree(p);
        return BANIX_ENOMEM;
    }

    rf->fd       = 0;               /* 真正的 fd 由调用方(vfs)装表时填 */
    rf->offset   = 0;
    rf->flags    = BANIX_O_RDONLY;
    rf->refcount = 1;
    rf->inode    = in;
    rf->fops     = &g_pipe_read_fops;   /* 覆盖 inode->fops: 读方向 */
    rf->priv     = p;

    wf->fd       = 0;
    wf->offset   = 0;
    wf->flags    = BANIX_O_WRONLY;
    wf->refcount = 1;
    wf->inode    = in;
    wf->fops     = &g_pipe_write_fops;  /* 覆盖 inode->fops: 写方向 */
    wf->priv     = p;

    vfs_inode_get(in);              /* 第二个 file 也持一份 inode 引用 */

    *read_end  = rf;
    *write_end = wf;
    return BANIX_OK;
}
