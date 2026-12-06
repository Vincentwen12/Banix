/*
 * Banix — VFS file 对象与数据通路 (阶段 5): file 生命周期 / read / write /
 * stat / unlink / mkdir / rmdir。
 *
 * ---------------------------- offset 归属 (vfs.h 冻结契约) ----------------------------
 * `file->offset` 由 **fops 自己读取并推进**:
 *   - vfs_read / vfs_write 只做"能否读/能否写"的校验, 然后把 (f, buf, n) 原样
 *     交给 f->fops->read/write, **绝不**在返回之后对 offset 做任何加减。
 *   - 目录 fd 的 "读一次 == 一个条目序号" 这条规则只有目录的 fops 知道; VFS 一旦
 *     也补一次, 就会出现"读一次跳两块"或"永远读同一块"。
 *   - O_APPEND 同样归 fops (它看得到 f->flags)。
 *   - 因为按 inode 类型特判是禁止的, 所以目录 fd 的 fops 由**文件系统提供**
 *     (vfs.h: readdir 是 VFS 与 fs 的内部约定, read 是 fops 面向 f->offset 的行为)。
 *
 * ---------------------------- file 的引用计数 ----------------------------
 * file->refcount == 有多少个 fd 槽位指向这个 file 对象。
 *   - 最后一个引用消失时才回调 fops->close (管道靠它唤醒对端), 再放掉 inode 引用;
 *   - F_DUPFD 共享同一个 file 对象 -> 只加 file 的引用;
 *   - vfs_fdtable_dup_stdio 复制出**新的** file 对象 -> 额外加 inode 的引用 (见 fd.c)。
 *
 * ---------------------------- 命名空间操作 ----------------------------
 * unlink / mkdir / rmdir 的公共骨架: 拆路径 -> 校验 -> 转文件系统 -> 记账。
 * "nlink-- 且归零置 zombie + 从 dcache 摘除" 由 VFS 的 vfs_dentry_unlink() 统一做
 * (vfs.h 描述的 unlink 语义), 文件系统只负责删除自己私有的目录记录。
 */

#include <kernel/vfs.h>

#include <kernel/kheap.h>
#include <kernel/kprintf.h>
#include <kernel/kstring.h>
#include <kernel/panic.h>
#include <kernel/spinlock.h>

#include <stddef.h>

/*
 * 临时诊断 (默认关, -DVFS_TRACE 打开; build.ps1 用 $env:BANIX_DIAG 传):
 * 在 vfs_write 的**返回点**打印 fd / n / ret —— 用来判定"写了却返回 0"是发生在
 * 本层之前、之中还是之后。普通构建里展开为空, 一个字节输出都不加。
 */
#ifdef VFS_TRACE
#define VFS_TRACE_WRITE(fd_, n_, ret_)                                   \
    kprintf("[VFS] write fd=%d n=%lu ret=%ld\n",                         \
            (int)(fd_), (unsigned long)(n_), (long)(ret_))
#else
#define VFS_TRACE_WRITE(fd_, n_, ret_) ((void)0)
#endif

/* ------------------------------------------------------------------ */
/* 内部接口声明 (其它 .c 提供; 见各文件的说明)                           */
/* ------------------------------------------------------------------ */

uint64_t vfs_lock(void);
void     vfs_unlock(uint64_t flags);

void     vfs_dentry_unlink(struct dentry *d);
bool     vfs_dentry_is_mount_root(const struct dentry *d);
bool     vfs_mount_rdonly_dentry(const struct dentry *d);
bool     vfs_mount_rdonly_inode(const struct inode *in);

int  vfs_path_split(struct dentry *cwd, const char *path,
                    struct dentry **parent_out, char *name, size_t cap);

/* 本文件定义、供其它 .c 使用的内部符号 (自带原型, 也满足 -Wmissing-prototypes) */
const struct file_ops *vfs_empty_file_ops(void);
struct file *vfs_file_alloc(struct inode *in, uint32_t flags);
void         vfs_file_put(struct file *f);

#define VFS_ASSERT(cond, msg)                                                  \
    do {                                                                       \
        if (!(cond))                                                           \
            panic("vfs: " msg);                                                \
    } while (0)

/* ------------------------------------------------------------------ */
/* 空 file_ops                                                         */
/*                                                                     */
/* 文件系统没提供 fops 时用它做默认值: 每个槽位都是 NULL, 于是 vfs_read/write 返回 */
/* ENOSYS 而不是解引用空指针。显式写全每个成员, 免得 -Wmissing-field-initializers */
/* 在不同 GCC 版本上的行为差异, 也便于将来加成员时立刻看到这里要补。        */
/* ------------------------------------------------------------------ */

static const struct file_ops g_empty_file_ops = {
    .open  = NULL,
    .read  = NULL,
    .write = NULL,
    .close = NULL,
    .seek  = NULL,
    .ioctl = NULL,
};

const struct file_ops *vfs_empty_file_ops(void)
{
    return &g_empty_file_ops;
}

/* ------------------------------------------------------------------ */
/* struct file 生命周期                                                */
/* ------------------------------------------------------------------ */

/*
 * 分配一个 file 对象并绑定 inode。返回时 refcount == 1 (归调用方, 通常随即装进
 * fd 表)。fops 取 inode 的默认值; 需要覆盖 (管道) 的调用方自己改 f->fops。
 */
struct file *vfs_file_alloc(struct inode *in, uint32_t flags)
{
    if (in == NULL)
        return NULL;

    struct file *f = kzalloc(sizeof(*f));
    if (f == NULL)
        return NULL;

    f->fd       = (uint32_t)-1;      /* 装进 fd 表时填 */
    f->offset   = 0;
    f->flags    = flags;
    f->refcount = 1;
    f->inode    = in;
    f->fops     = in->fops;          /* file 的 fops 优先于 inode 的 */
    f->priv     = NULL;

    vfs_inode_get(in);               /* file 持有 inode 的一份引用 */
    return f;
}

/*
 * 放掉一份 file 引用。归零时:
 *   1) 回调 fops->close (可能阻塞, 例如管道要唤醒对端) —— 在**锁外**;
 *   2) 放掉 inode 引用;
 *   3) 释放 file 对象。
 */
void vfs_file_put(struct file *f)
{
    if (f == NULL)
        return;

    uint64_t lk = vfs_lock();
    VFS_ASSERT(f->refcount > 0, "vfs_file_put: refcount underflow");
    f->refcount--;
    bool last = (f->refcount == 0);
    vfs_unlock(lk);

    if (!last)
        return;

    struct inode *in = f->inode;

    if (f->fops != NULL && f->fops->close != NULL)
        (void)f->fops->close(in, f);

    vfs_inode_put(in);
    kfree(f);
}

/* ------------------------------------------------------------------ */
/* 数据通路: 只校验 + 转发 fops (绝不碰 f->offset)                       */
/* ------------------------------------------------------------------ */

static struct file *fd_file(int fd)
{
    struct fdtable *t = vfs_current_fds();
    if (t == NULL || fd < 0 || fd >= VFS_FD_MAX)
        return NULL;
    return t->files[fd];
}

long vfs_read(int fd, void *buf, size_t n)
{
    struct file *f = fd_file(fd);
    if (f == NULL)
        return BANIX_EBADF;
    if (buf == NULL && n != 0)
        return BANIX_EINVAL;

    /* 以写方式打开的对象不可读 */
    if ((f->flags & BANIX_O_ACCMODE) == BANIX_O_WRONLY)
        return BANIX_EBADF;

    if (f->fops == NULL || f->fops->read == NULL)
        return BANIX_ENOSYS;

    return f->fops->read(f, buf, n);
}

long vfs_write(int fd, const void *buf, size_t n)
{
    struct file *f = fd_file(fd);
    if (f == NULL)
        return BANIX_EBADF;
    if (buf == NULL && n != 0)
        return BANIX_EINVAL;

    /*
     * 写目录 -> EISDIR。这是**错误码优先级**的选择, 不是"按 inode 类型分派数据
     * 通路": 非目录对象仍然原封不动交给 fops。
     * 放在访问模式检查之前: 目录 fd 只能以只读方式打开 (vfs_open 拒绝以写方式
     * 打开目录), 若先查访问模式就会返回 EBADF, 把"写目录"这个更准确的结论盖掉。
     */
    if (BANIX_S_ISDIR(f->inode->type))
        return BANIX_EISDIR;

    /* 以只读方式打开的对象不可写 */
    if ((f->flags & BANIX_O_ACCMODE) == BANIX_O_RDONLY)
        return BANIX_EBADF;

    if (vfs_mount_rdonly_inode(f->inode))
        return BANIX_EROFS;

    if (f->fops == NULL || f->fops->write == NULL)
        return BANIX_ENOSYS;

    long ret = f->fops->write(f, buf, n);         /* 原样透传 op 的返回值 */
    VFS_TRACE_WRITE(fd, n, ret);                  /* 默认关: 见文件上方的宏 */
    return ret;
}

/* ------------------------------------------------------------------ */
/* stat                                                                */
/* ------------------------------------------------------------------ */

static void fill_stat(const struct inode *in, struct banix_stat *out)
{
    memset(out, 0, sizeof(*out));    /* reserved[4] 由这里保证全 0 */

    out->st_mode  = in->type | (in->mode & 0x0FFFu);
    out->st_uid   = in->uid;
    out->st_gid   = in->gid;
    /* banix_stat.st_size 是 32 位: 超出就饱和, 绝不让高位把值绕回 0 */
    out->st_size  = (in->size > 0xFFFFFFFFull) ? 0xFFFFFFFFu : (uint32_t)in->size;
    out->st_ino   = in->ino;
    out->st_atime = in->atime;
    out->st_mtime = in->mtime;
    out->st_ctime = in->ctime;
}

int vfs_stat_path(const char *path, struct banix_stat *out)
{
    if (out == NULL)
        return BANIX_EINVAL;

    struct dentry *d = NULL;
    int rc = vfs_lookup_at(vfs_current_cwd(), path, &d);
    if (rc != BANIX_OK)
        return rc;

    fill_stat(d->inode, out);
    vfs_dentry_put(d);
    return BANIX_OK;
}

int vfs_stat_fd(int fd, struct banix_stat *out)
{
    if (out == NULL)
        return BANIX_EINVAL;

    struct file *f = fd_file(fd);
    if (f == NULL)
        return BANIX_EBADF;

    fill_stat(f->inode, out);
    return BANIX_OK;
}

/* ------------------------------------------------------------------ */
/* 命名空间操作                                                        */
/* ------------------------------------------------------------------ */

int vfs_unlink(const char *path)
{
    struct dentry *parent = NULL;
    struct dentry *victim = NULL;
    char name[VFS_NAME_MAX + 1];

    /*
     * 顺序是硬要求 (踩过): **先解析出目标并判类型, 再拆"父 + 名字"**。
     * 反过来的话 "/" 拆不出"父+名字", vfs_path_split 直接回 ENOENT, 类型检查
     * 根本没机会执行 —— unlink("/") 于是变成 ENOENT, 而不是"目录不可 unlink"。
     *
     * 错误码约定 (与 Linux 一致, 且 unlink/rmdir 两侧一致):
     *   unlink(目录, 含 "/" 与挂载点) -> EISDIR   删目录请用 rmdir
     *   rmdir(非目录)                -> ENOTDIR  删文件请用 unlink
     *   rmdir("/") / rmdir(挂载点)   -> EBUSY    根与挂载点不可删除
     *   目标不存在                   -> ENOENT
     * 另外: 存在性在只读挂载判定**之前**检查, 所以只读挂载上删一个不存在的名字
     * 得到 ENOENT (而不是 EROFS) —— 与 POSIX 一致。
     */
    int rc = vfs_lookup_at(vfs_current_cwd(), path, &victim);
    if (rc != BANIX_OK)
        return rc;                       /* ENOENT / ENOTDIR / ELOOP ... 原样透传 */

    if (BANIX_S_ISDIR(victim->inode->type)) {
        vfs_dentry_put(victim);
        return BANIX_EISDIR;             /* 删除目录请用 rmdir */
    }

    rc = vfs_path_split(vfs_current_cwd(), path, &parent, name, sizeof(name));
    if (rc != BANIX_OK) {
        vfs_dentry_put(victim);
        return rc;
    }

    if (!BANIX_S_ISDIR(parent->inode->type)) {
        vfs_dentry_put(victim);
        vfs_dentry_put(parent);
        return BANIX_ENOTDIR;
    }
    if (vfs_mount_rdonly_dentry(parent)) {
        vfs_dentry_put(victim);
        vfs_dentry_put(parent);
        return BANIX_EROFS;
    }
    if (parent->inode->iops == NULL || parent->inode->iops->unlink == NULL) {
        vfs_dentry_put(victim);
        vfs_dentry_put(parent);
        return BANIX_ENOSYS;
    }

    rc = parent->inode->iops->unlink(parent->inode, name);
    if (rc == BANIX_OK) {
        /*
         * 只有文件系统真的删掉了, 才做记账:
         * nlink-- (归零置 zombie) + 从 dcache 摘除 —— 这是 VFS 的统一规则。
         */
        vfs_dentry_unlink(victim);
    }

    vfs_dentry_put(victim);
    vfs_dentry_put(parent);
    return rc;
}

int vfs_mkdir(const char *path, uint32_t mode)
{
    struct dentry *parent = NULL;
    char name[VFS_NAME_MAX + 1];

    int rc = vfs_path_split(vfs_current_cwd(), path, &parent, name, sizeof(name));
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
    if (parent->inode->iops == NULL || parent->inode->iops->mkdir == NULL) {
        vfs_dentry_put(parent);
        return BANIX_ENOSYS;
    }

    rc = parent->inode->iops->mkdir(parent->inode, name, mode);
    /*
     * 刻意**不**在这里做 post-lookup: mkdir 的签名只回 int, 文件系统不会把新
     * dentry 交出来; 如果 VFS 紧接着 lookup, 就会在文件系统已经放掉自己那份
     * alloc 引用之后遇到一个 refcount==0 的 inode (合法但容易踩), 而且会诱导
     * 文件系统在 mkdir 里也造一个没人挂的 dentry。
     *
     * 因此新目录**懒进 dcache**: 下一次 lookup 到这个名字时, path.c 会调
     * iops->lookup、把结果挂链并缓存。目录已经建好这件事不依赖缓存。
     */
    vfs_dentry_put(parent);
    return rc;
}

int vfs_rmdir(const char *path)
{
    struct dentry *parent = NULL;
    struct dentry *victim = NULL;
    char name[VFS_NAME_MAX + 1];

    /*
     * 与 vfs_unlink 同一套顺序要求: 先解析目标、判类型/可删性, 再拆父+名字。
     * 拆路径对 "/" 会回 ENOENT, 所以任何"必须对根生效"的判定都要放在它前面。
     */
    int rc = vfs_lookup_at(vfs_current_cwd(), path, &victim);
    if (rc != BANIX_OK)
        return rc;

    if (!BANIX_S_ISDIR(victim->inode->type)) {
        vfs_dentry_put(victim);
        return BANIX_ENOTDIR;            /* 删除文件请用 unlink */
    }

    /*
     * 根与挂载点不可删除 -> EBUSY。
     *   - 根: 从路径解析出来的 dentry 里, parent == NULL 的只可能是根
     *     (其余对象都由 path.c 挂进树, parent 非 NULL);
     *   - 挂载点: 删掉它会把整个挂载的文件系统从命名空间里摘走, 更该阻止。
     * 两者都必须在这里判 —— 挂载点判定若放到拆路径之后, rmdir("/mnt") 会先被
     * "非空目录" 拦成 ENOTEMPTY, 给出一个误导性的错误码。
     */
    if (victim->parent == NULL || vfs_dentry_is_mount_root(victim)) {
        vfs_dentry_put(victim);
        return BANIX_EBUSY;
    }

    rc = vfs_path_split(vfs_current_cwd(), path, &parent, name, sizeof(name));
    if (rc != BANIX_OK) {
        vfs_dentry_put(victim);
        return rc;
    }

    if (!BANIX_S_ISDIR(parent->inode->type)) {
        vfs_dentry_put(victim);
        vfs_dentry_put(parent);
        return BANIX_ENOTDIR;
    }
    /*
     * 只读挂载的判定放在"非空"之前: 挂载整体不可写是更根本的原因, 先报 EROFS
     * 比先报 ENOTEMPTY 更能说明问题 (而且只读挂载上本来就不可能清空它)。
     */
    if (vfs_mount_rdonly_dentry(parent)) {
        vfs_dentry_put(victim);
        vfs_dentry_put(parent);
        return BANIX_EROFS;
    }
    if (parent->inode->iops == NULL || parent->inode->iops->rmdir == NULL) {
        vfs_dentry_put(victim);
        vfs_dentry_put(parent);
        return BANIX_ENOSYS;
    }
    /*
     * 非空目录 -> ENOTEMPTY。dentry 树是 VFS 自己维护的, 所以这一条在 VFS 层
     * 就能可靠判定 (子链非空即非空目录), 不必依赖文件系统的实现细节。
     */
    if (victim->children != NULL) {
        vfs_dentry_put(victim);
        vfs_dentry_put(parent);
        return BANIX_ENOTEMPTY;
    }

    rc = parent->inode->iops->rmdir(parent->inode, name);
    if (rc == BANIX_OK)
        vfs_dentry_unlink(victim);
    else if (rc == BANIX_ENOTEMPTY)
        (void)0;                         /* 文件系统也判了一次, 结论一致 */

    vfs_dentry_put(victim);
    vfs_dentry_put(parent);
    return rc;
}
