/*
 * Banix — VFS 核心 (阶段 5): 对象生命周期 / 挂载表 / dcache / 引用计数 / 延迟删除。
 *
 * ---------------------------- 本文件的职责边界 ----------------------------
 * VFS 把"引用计数"和"延迟删除"这两件最容易出错的事**只实现一遍**:
 *
 *   refcount (被 file/dentry 引用) 与 nlink (目录项数) 是两回事:
 *     - unlink/rmdir 只递减 nlink, 并在 nlink 归零时置 zombie;
 *     - **nlink==0 && refcount==0 才真正释放** —— 释放动作发生在 vfs_reap(),
 *       而不是在 vfs_inode_put() 里。这样才能做到"文件已 unlink 但仍被打开 ->
 *       继续可用, 关闭最后一个 fd 之后才真正消失"。
 *
 *   所有 inode/dentry 的引用增减都必须走本文件的 vfs_inode_* / vfs_dentry_*
 *   两组函数, 各文件系统**不许**自己动 refcount 字段。
 *
 * ---------------------------- 归属划分 (与 vfs.h 的冻结契约一致) ----------------------------
 *   * 目录项的父子链 (dentry->parent / ->children / ->sibling) 由 **VFS 维护**:
 *     fs 的 lookup 只拿得到父 inode, 所以它返回的 dentry **parent 留 NULL**,
 *     由 path.c 在命中/新建时调用 vfs_dentry_link() 挂链。
 *   * dentry 树本身就是 dcache: path.c 解析每一段时先扫父->children, 命中直接复用,
 *     不调 fs 的 lookup。这样即使 fs 每次 lookup 都新建 dentry, 树里同一个
 *     (父, 名字) 也只有一个 —— 不重复分配、不泄漏, 且 dentry 同一性由 VFS 保证。
 *   * file->offset **归 fops**: VFS 在 read/write/seek 里只校验并转发, 绝不推进它。
 *
 * ---------------------------- 文件系统必须遵守的契约 ----------------------------
 * 1) inode 用 vfs_inode_alloc() 分配 (它把对象挂进 VFS 的 inode 表, vfs_reap 才
 *    找得到它), 不要自己 kmalloc 一个 struct inode —— 那样永远不会被回收。
 * 2) dentry 用 vfs_dentry_alloc(name, inode, NULL) 分配 (parent 留 NULL, 由 VFS 挂链)。
 * 3) unlink/rmdir 只负责删除**文件系统私有的目录记录** (数据块等); 目录项的
 *    nlink 记账与从树上摘除由 VFS 的 vfs_unlink/vfs_rmdir 调 vfs_dentry_unlink()
 *    统一完成 —— fs 不要重复做, 否则就是双重记账。
 * 4) inode 真正释放之前, VFS 会调用 weak 符号 vfs_inode_release_hook() (若文件系统
 *    定义了它), 供其归还 priv 指向的数据页/缓冲。
 *
 * ---------------------------- 锁 ----------------------------
 * 一把 g_vfs_lock 保护: 挂载表 / inode 表 / dentry 父子链 / 各对象的 refcount。
 * 铁律: **持有它时绝不做可能阻塞的事** (不调 fs 的 read/write/seek, 不等
 * wait_queue, 不调 schedule, 不 kfree)。本文件只在自己的临界区里改字段,
 * 需要回调文件系统或 kfree 时一律先解锁。
 */

#include <kernel/vfs.h>

#include <kernel/kheap.h>
#include <kernel/kprintf.h>
#include <kernel/kstring.h>
#include <kernel/panic.h>
#include <kernel/spinlock.h>

#include <stddef.h>

/* ------------------------------------------------------------------ */
/* 内部接口声明                                                        */
/*                                                                     */
/* 写盘范围只有 4 个 .c 文件, 不能新增头文件; 跨文件用到的内部符号在这里  */
/* 集中声明, 命名一律 vfs_ 前缀, 避免与冻结的公开接口混淆。              */
/* ------------------------------------------------------------------ */

/* file.c 提供: "空" file_ops (fs 没提供 fops 时的默认值, 每个槽位 NULL) */
const struct file_ops *vfs_empty_file_ops(void);

/*
 * 本文件定义、供其它 .c 使用的内部符号。
 * 集中在这里自带原型: 一是让跨文件调用有个单一出处, 二是满足
 * -Wmissing-prototypes (硬化旗标) 对"导出符号必须自带原型"的要求。
 */
uint64_t       vfs_lock(void);
void           vfs_unlock(uint64_t flags);
uint32_t       vfs_type_to_sif(enum vfs_type t);
enum vfs_type  vfs_sif_to_type(uint32_t mode);
void           vfs_inode_mark_linked(struct inode *in);
void           vfs_dentry_link(struct dentry *child, struct dentry *parent);
struct dentry *vfs_dcache_lookup(struct dentry *parent, const char *name);
void           vfs_dentry_unlink(struct dentry *d);
struct dentry *vfs_root_get(void);
bool           vfs_dentry_is_mount_root(const struct dentry *d);
bool           vfs_mount_rdonly_dentry(const struct dentry *d);
bool           vfs_mount_rdonly_inode(const struct inode *in);

/*
 * 最终释放钩子由 inode_ops->evict 提供 (vfs.h 冻结契约): 挂载点可能来自不同
 * 文件系统, 只有 inode 自己的操作表才知道该找谁归还 priv —— 全局 hook 做不到
 * 这一点, 所以本文件不定义任何全局释放钩子, 一律走 iops->evict。
 */

/* 断言: 违反即内核 bug, 明确 panic, 绝不放任 refcount 变成负数/泄漏 */
#define VFS_ASSERT(cond, msg)                                                  \
    do {                                                                       \
        if (!(cond))                                                           \
            panic("vfs: " msg);                                                \
    } while (0)

/* ------------------------------------------------------------------ */
/* 全局状态                                                            */
/* ------------------------------------------------------------------ */

static spinlock_t g_vfs_lock = SPINLOCK_INITIALIZER;

/*
 * inode 表节点。struct inode 必须是**第一个成员**: vfs_inode_alloc 返回
 * &node->in, 将来 kfree(inode) 就等于 kfree(node)。vfs.h 里 struct inode 没有
 * 链表指针 (接口已冻结), 所以用这个外壳节点来串成 inode 表, 供 vfs_reap 遍历。
 */
struct inode_node {
    struct inode       in;
    struct inode_node *next;
};

static struct inode_node *g_inodes;      /* inode 表 (单链表, 头插) */
static uint64_t           g_next_ino = 1;

/*
 * 全部 dentry 的表 (含**尚未挂链**的那些)。
 *
 * 为什么需要它: dentry 树只覆盖"从根可达"的对象, 而文件系统允许先造一个 dentry
 * 放在自己的目录记录里、等 VFS 第一次 lookup 时才挂进树 (vfs.h 的冻结契约)。
 * 这种"活着但没挂链"的 dentry 不在树里, 对账时会漏掉 —— 诊断工具必须能看到它们
 * (本次修掉的挂载点 use-after-free 正是这类对象被提前释放)。
 * 与 inode 一样用外壳节点: struct dentry 必须是第一个成员, 这样 kfree(dentry)
 * 就等于 kfree(node); vfs.h 里 struct dentry 没有链表字段 (接口已冻结)。
 */
struct dentry_node {
    struct dentry       d;
    struct dentry_node *next;
};

static struct dentry_node *g_dentries;

/* 挂载表。struct mount 定义在 vfs.h; 用静态数组 + 计数, 不用堆。 */
static struct mount g_mounts[VFS_MOUNT_MAX];
static uint32_t     g_mount_count;

/* 根 dentry 与"根上是否已挂文件系统" (占位根不算挂载) */
static struct dentry *g_root;
static bool           g_root_fs_mounted;
static bool           g_vfs_initialized;

/*
 * 引用账目诊断用的计数 (只在 selftest 里通过 vfs_dump_refs() 读取)。
 *
 * 刻意统计**每一次 refcount 增减**, 而不是只统计 vfs_*_get/put 四个 API 的调用:
 * 还有几处直接调整计数 (root_get / dcache_lookup 命中 / dentry_detach /
 * dentry_alloc 的初值 1 / inode_alloc 的初值 1), 只数 API 会让"net"永远偏负、
 * 完全失去意义。这样统计之后:
 *     net = inc - dec 应当**等于**当前所有对象 refcount 之和,
 * dump 会把两者都打出来 —— 对不上就说明有增减点没计数 (instrumentation 自身
 * 的缺漏), 对得上就说明账目自洽, 可以拿前后差值定位是哪一侧失衡。
 */
static uint64_t g_inode_ref_inc;
static uint64_t g_inode_ref_dec;
static uint64_t g_dentry_ref_inc;
static uint64_t g_dentry_ref_dec;

/* ------------------------------------------------------------------ */
/* 锁的内部接口 (file.c / fd.c 需要保护自己的 refcount 字段)             */
/* ------------------------------------------------------------------ */

uint64_t vfs_lock(void)
{
    return spin_lock_irqsave(&g_vfs_lock);
}

void vfs_unlock(uint64_t flags)
{
    spin_unlock_irqrestore(&g_vfs_lock, flags);
}

/* ------------------------------------------------------------------ */
/* 类型互转: enum vfs_type <-> BANIX_S_IF*                              */
/*                                                                     */
/* vfs.h: "文件类型的 vfs_type <-> BANIX_S_IF* 互转由 vfs.c 内部完成,    */
/* 外部只用 S_IF*" —— 所以 inode->type 里存的是 BANIX_S_IF* 位。         */
/* ------------------------------------------------------------------ */

uint32_t vfs_type_to_sif(enum vfs_type t)
{
    switch (t) {
    case VFS_REG:  return BANIX_S_IFREG;
    case VFS_DIR:  return BANIX_S_IFDIR;
    case VFS_CHR:  return BANIX_S_IFCHR;
    case VFS_PIPE: return BANIX_S_IFPIPE;
    case VFS_NONE:
    default:       return 0u;
    }
}

enum vfs_type vfs_sif_to_type(uint32_t mode)
{
    switch (mode & BANIX_S_IFMT) {
    case BANIX_S_IFREG:  return VFS_REG;
    case BANIX_S_IFDIR:  return VFS_DIR;
    case BANIX_S_IFCHR:  return VFS_CHR;
    case BANIX_S_IFPIPE: return VFS_PIPE;
    default:             return VFS_NONE;
    }
}

/* ------------------------------------------------------------------ */
/* 空操作表: 文件系统只填需要的那几项                                    */
/*                                                                     */
/* 显式给每个成员写一次 (而不是 { 0 }): 免得 -Wmissing-field-initializers */
/* 在不同 GCC 版本上的行为差异, 也便于将来加成员时立刻看到这里要补。       */
/* ------------------------------------------------------------------ */

const struct inode_ops vfs_empty_inode_ops = {
    .lookup  = NULL,
    .create  = NULL,
    .unlink  = NULL,
    .mkdir   = NULL,
    .rmdir   = NULL,
    .evict   = NULL,
    .readdir = NULL,
};

/* ------------------------------------------------------------------ */
/* inode: 分配 / 引用                                                   */
/* ------------------------------------------------------------------ */

struct inode *vfs_inode_alloc(enum vfs_type type, uint32_t mode,
                              const struct inode_ops *iops,
                              const struct file_ops *fops)
{
    struct inode_node *n = kzalloc(sizeof(*n));
    if (n == NULL)
        return NULL;

    struct inode *in = &n->in;

    in->type  = vfs_type_to_sif(type);
    in->mode  = mode & 0x0FFFu;          /* 只留权限位 (含 setuid/setgid/sticky) */
    in->uid   = 0;                       /* 阶段 5: 恒 root */
    in->gid   = 0;
    in->size  = 0;
    in->atime = 0;
    in->mtime = 0;
    in->ctime = 0;
    in->refcount = 1;                    /* 调用方持有一份引用 */
    g_inode_ref_inc++;
    in->nlink    = 0;                    /* 建立目录项时被 VFS/fs 置 1 */
    in->zombie   = false;
    in->iops  = (iops != NULL) ? iops : &vfs_empty_inode_ops;

    /*
     * fops 为 NULL 时用"空" ops: 每个槽位都是 NULL, 调用方拿到 ENOSYS 而不是
     * 空指针崩溃。**目录也一样** —— 按 vfs.h 的冻结契约, 目录 fd 的 read
     * (一次返回一条 banix_dirent) 由**文件系统提供的** file_ops 负责,
     * VFS 不替它兜底, 也不在 vfs_read 里按 inode 类型特判。
     */
    in->fops = (fops != NULL) ? fops : vfs_empty_file_ops();

    in->sb   = NULL;
    in->priv = NULL;

    uint64_t flags = spin_lock_irqsave(&g_vfs_lock);
    in->ino = g_next_ino++;
    n->next = g_inodes;
    g_inodes = n;
    spin_unlock_irqrestore(&g_vfs_lock, flags);

    return in;
}

/*
 * 引用计数: refcount == "有多少个引用者" (dentry / file)。
 *
 * 注意一个**合法**状态: 一个已经在文件系统里有名字 (nlink >= 1) 但当前没有被任何
 * dentry 缓存、也没被打开的 inode, refcount 就是 0 —— 它并没有死, vfs_reap 也不会
 * 回收它 (回收条件是 nlink==0 **且** refcount==0)。所以这里的断言只能判"真正
 * 可回收的死对象", 不能要求 refcount > 0:
 *
 *     refcount == 0 && nlink == 0   -> 已可回收(或已回收), 这才是非法的 get
 *
 * 触发场景: 假 fs / ramfs 的 mkdir 建好 inode 后放掉 alloc 那份, 此时还没有任何
 * dentry (dentry 要等第一次 lookup 才由 VFS 缓存并挂链)。
 */
void vfs_inode_get(struct inode *in)
{
    if (in == NULL)
        return;

    uint64_t flags = spin_lock_irqsave(&g_vfs_lock);
    VFS_ASSERT(!(in->refcount == 0 && in->nlink == 0),
               "vfs_inode_get on a reapable/dead inode");
    g_inode_ref_inc++;
    in->refcount++;
    spin_unlock_irqrestore(&g_vfs_lock, flags);
}

/*
 * 递减引用。**刻意不在这里释放**: 释放统一由 vfs_reap() 在
 * (nlink==0 && refcount==0) 时做, 这样"已 unlink 但仍打开"的文件才能继续用。
 */
void vfs_inode_put(struct inode *in)
{
    if (in == NULL)
        return;

    uint64_t flags = spin_lock_irqsave(&g_vfs_lock);
    VFS_ASSERT(in->refcount > 0, "vfs_inode_put: refcount underflow");
    g_inode_ref_dec++;
    in->refcount--;
    spin_unlock_irqrestore(&g_vfs_lock, flags);
}

/*
 * VFS 新建了一个目录项之后调用: 保证这个已被链接的 inode 至少 nlink==1。
 * 用"小于 1 才置 1"而不是自增 —— 文件系统若自己也维护了 nlink, 不会被重复计数。
 */
void vfs_inode_mark_linked(struct inode *in)
{
    if (in == NULL)
        return;

    uint64_t flags = spin_lock_irqsave(&g_vfs_lock);
    if (in->nlink < 1)
        in->nlink = 1;
    spin_unlock_irqrestore(&g_vfs_lock, flags);
}

/* ------------------------------------------------------------------ */
/* dentry: 分配 / 引用 / 挂链 / 摘除                                    */
/* ------------------------------------------------------------------ */

/* 在父目录的子链尾部追加 (vfs.h: children 的顺序即创建顺序) —— 持锁调用 */
static void dentry_append_child_locked(struct dentry *parent, struct dentry *child)
{
    child->sibling = NULL;
    if (parent->children == NULL) {
        parent->children = child;
        return;
    }
    struct dentry *tail = parent->children;
    while (tail->sibling != NULL)
        tail = tail->sibling;
    tail->sibling = child;
}

/* 下面 vfs_dentry_alloc 会用到 vfs_dentry_link (原型见本文件顶部的内部符号块) */

/*
 * 分配一个 dentry。返回时 refcount == 1。
 *
 * parent 传 NULL (vfs.h 契约: fs 侧只造绑定到子 inode 的 dentry, 挂链归 VFS)
 * 时对象不挂在任何父目录下, 等 path.c 调用 vfs_dentry_link() 再挂。
 * 传非 NULL 时这里直接挂上 —— 对调用方是容错的, 两种用法结果一致。
 */
struct dentry *vfs_dentry_alloc(const char *name, struct inode *in,
                                struct dentry *parent)
{
    if (name == NULL || in == NULL)
        return NULL;
    if (strlen(name) > VFS_NAME_MAX)
        return NULL;

    struct dentry_node *node = kzalloc(sizeof(*node));
    if (node == NULL)
        return NULL;
    struct dentry *d = &node->d;

    strcpy(d->name, name);
    d->inode    = in;
    d->parent   = NULL;
    d->children = NULL;
    d->sibling  = NULL;
    d->refcount = 1;                 /* 这一份归"目录树"; 调用方的引用用 vfs_dentry_get */
    g_dentry_ref_inc++;

    vfs_inode_get(in);               /* dentry 引用 inode */

    /* 登记进全局 dentry 表 (诊断用; 也覆盖"活着但还没挂链"的对象) */
    uint64_t flags = spin_lock_irqsave(&g_vfs_lock);
    node->next = g_dentries;
    g_dentries = node;
    spin_unlock_irqrestore(&g_vfs_lock, flags);

    if (parent != NULL)
        vfs_dentry_link(d, parent);

    return d;
}

/*
 * 把 child 挂进 parent 的子链 (path.c 拿到 fs 返回的 dentry 后调用)。
 * 已经挂过的 (child->parent != NULL) 直接返回 —— 幂等, 不会挂两次。
 */
void vfs_dentry_link(struct dentry *child, struct dentry *parent)
{
    if (child == NULL || parent == NULL)
        return;

    uint64_t flags = spin_lock_irqsave(&g_vfs_lock);
    if (child->parent == NULL) {
        child->parent = parent;
        dentry_append_child_locked(parent, child);
    }
    spin_unlock_irqrestore(&g_vfs_lock, flags);
}

/*
 * 最小 dcache 查找: 在 parent->children 里找同名的 dentry, 找到返回**已加引用**
 * 的指针, 没找到返回 NULL。命中时 path.c 直接复用, 不再调 fs 的 lookup。
 */
struct dentry *vfs_dcache_lookup(struct dentry *parent, const char *name)
{
    if (parent == NULL || name == NULL)
        return NULL;

    struct dentry *hit = NULL;
    uint64_t flags = spin_lock_irqsave(&g_vfs_lock);
    for (struct dentry *c = parent->children; c != NULL; c = c->sibling) {
        if (strcmp(c->name, name) == 0) {
            hit = c;
            hit->refcount++;
            g_dentry_ref_inc++;
            break;
        }
    }
    spin_unlock_irqrestore(&g_vfs_lock, flags);
    return hit;
}

void vfs_dentry_get(struct dentry *d)
{
    if (d == NULL)
        return;

    uint64_t flags = spin_lock_irqsave(&g_vfs_lock);
    VFS_ASSERT(d->refcount > 0, "vfs_dentry_get on a dead dentry");
    g_dentry_ref_inc++;
    d->refcount++;
    spin_unlock_irqrestore(&g_vfs_lock, flags);
}

/* 引用归零且已从树上摘下的 dentry -> 释放 (放掉 inode 引用 + 从表摘除 + kfree) */
static void dentry_free(struct dentry *d)
{
    vfs_inode_put(d->inode);

    uint64_t flags = spin_lock_irqsave(&g_vfs_lock);
    struct dentry_node **pp = &g_dentries;
    while (*pp != NULL && &(*pp)->d != d)
        pp = &(*pp)->next;
    if (*pp != NULL)
        *pp = (*pp)->next;
    spin_unlock_irqrestore(&g_vfs_lock, flags);

    kfree(d);                        /* d 就是外壳节点的地址 (第一个成员) */
}

void vfs_dentry_put(struct dentry *d)
{
    if (d == NULL)
        return;

    bool reap = false;
    uint64_t flags = spin_lock_irqsave(&g_vfs_lock);

    /*
     * 下溢说明引用计数被多放了一次 —— 与其只报一句 "underflow", 这里把对象的
     * 身份一起打出来 (名字/父/引用数/所属 inode)。这类 bug 的现场很难靠猜定位,
     * 一行身份信息往往就能直接指出是哪条路径。
     * (d 可能已经被释放; 这是在崩溃路径上的尽力而为读取。)
     */
    if (d->refcount <= 0) {
        panic("vfs: dentry_put underflow: name='%s' rc=%d parent=%p ino=%lu",
              d->name, d->refcount, (void *)d->parent,
              (unsigned long)((d->inode != NULL) ? d->inode->ino : 0));
    }

    g_dentry_ref_dec++;
    d->refcount--;
    /* 仍挂在树上 (parent != NULL) 的 dentry 由树持有那一份引用, 不会到 0 */
    if (d->refcount == 0 && d->parent == NULL)
        reap = true;
    spin_unlock_irqrestore(&g_vfs_lock, flags);

    if (reap)
        dentry_free(d);
}

/*
 * 把 child 从父链摘掉, 并放掉"树"的那一份引用。
 * 已经被别处摘过 (child->parent == NULL) 时只做后半段 —— 幂等, 不会重复摘链。
 * 若调用方自己还持有引用, 这里不会释放对象; 等它 put 之后才真正释放。
 */
void vfs_dentry_detach(struct dentry *child)
{
    if (child == NULL)
        return;

    bool reap = false;
    uint64_t flags = spin_lock_irqsave(&g_vfs_lock);

    struct dentry *parent = child->parent;
    if (parent != NULL) {
        struct dentry **pp = &parent->children;
        while (*pp != NULL && *pp != child)
            pp = &(*pp)->sibling;
        if (*pp == child)
            *pp = child->sibling;
        child->parent  = NULL;
        child->sibling = NULL;
    }

    VFS_ASSERT(child->refcount > 0, "vfs_dentry_detach: refcount underflow");
    child->refcount--;
    g_dentry_ref_dec++;
    if (child->refcount == 0)
        reap = true;
    spin_unlock_irqrestore(&g_vfs_lock, flags);

    if (reap)
        dentry_free(child);
}

/*
 * 目录项删除的记账 (VFS 的 vfs_unlink/vfs_rmdir 走这里):
 *   nlink-- (递减到 0 则置 zombie) + 从树上摘除 dentry。
 *
 * nlink 的递减带保护 (nlink > 0 才减): 万一同一个目录项被记账两次, 结果也只是
 * 提前进入 zombie, 而**不会**把 nlink 减成负数 —— 真正的释放仍由
 * (nlink==0 && refcount==0) 决定, 所以不会产生 use-after-free。
 */
void vfs_dentry_unlink(struct dentry *d)
{
    if (d == NULL || d->inode == NULL)
        return;

    struct inode *in = d->inode;

    uint64_t flags = spin_lock_irqsave(&g_vfs_lock);
    if (in->nlink > 0)
        in->nlink--;
    if (in->nlink == 0)
        in->zombie = true;
    spin_unlock_irqrestore(&g_vfs_lock, flags);

    vfs_dentry_detach(d);
}

/* ------------------------------------------------------------------ */
/* 根 / 挂载表                                                         */
/* ------------------------------------------------------------------ */

/* 取根 dentry 并加一份引用 (无根则 NULL) */
struct dentry *vfs_root_get(void)
{
    uint64_t flags = spin_lock_irqsave(&g_vfs_lock);
    struct dentry *d = g_root;
    if (d != NULL) {
        d->refcount++;
        g_dentry_ref_inc++;
    }
    spin_unlock_irqrestore(&g_vfs_lock, flags);
    return d;
}

/* dentry 是否正好是一个挂载点 (挂载表里的 root) —— 调用方需持有 g_vfs_lock */
static bool dentry_is_mount_root_locked(const struct dentry *d)
{
    for (uint32_t i = 0; i < g_mount_count; i++) {
        if (g_mounts[i].root == d)
            return true;
    }
    return false;
}

/*
 * 对外(内部)版本: 给 file.c 的 vfs_rmdir 用 —— 挂载点不可删除 (EBUSY)。
 * 做成内部符号是因为挂载表是 vfs.c 的私有状态; 判定语义与上面那个完全相同,
 * 只是自己取一次锁, 这样调用方**不需要**持锁 (它手上可能还拿着 dentry 引用,
 * 但绝不能在持 VFS 锁时去走别的路径)。
 */
bool vfs_dentry_is_mount_root(const struct dentry *d)
{
    if (d == NULL)
        return false;

    uint64_t flags = spin_lock_irqsave(&g_vfs_lock);
    bool yes = dentry_is_mount_root_locked(d);
    spin_unlock_irqrestore(&g_vfs_lock, flags);
    return yes;
}

/*
 * 沿 dentry 的 parent 链向上找它所属的挂载; 找不到返回 NULL。
 * 用"走到哪个挂载点"而不是 inode->sb 来判断只读: 各 fs 未必把 sb 传播到每个
 * inode, 而 dentry 链是 VFS 自己维护的, 一定可靠。
 */
static const struct mount *mount_of_dentry(const struct dentry *d)
{
    for (const struct dentry *p = d; p != NULL; p = p->parent) {
        for (uint32_t i = 0; i < g_mount_count; i++) {
            if (g_mounts[i].root == p)
                return &g_mounts[i];
        }
    }
    return NULL;
}

bool vfs_mount_rdonly_dentry(const struct dentry *d)
{
    const struct mount *m = mount_of_dentry(d);
    return (m != NULL) && ((m->flags & VFS_MS_RDONLY) != 0);
}

bool vfs_mount_rdonly_inode(const struct inode *in)
{
    if (in == NULL || in->sb == NULL)
        return false;
    return (in->sb->flags & VFS_MS_RDONLY) != 0;
}

/* 判断挂载点路径是不是根本身 ("/" 或一串斜杠) */
static bool path_is_root(const char *path)
{
    if (path == NULL || path[0] != '/')
        return false;
    for (const char *p = path; *p != '\0'; p++) {
        if (*p != '/')
            return false;
    }
    return true;
}

void vfs_init(void)
{
    if (g_vfs_initialized)
        return;

    spin_lock_init(&g_vfs_lock);
    g_inodes = NULL;
    g_next_ino = 1;
    g_mount_count = 0;
    g_root = NULL;
    g_root_fs_mounted = false;

    /*
     * 先建一个**占位根**: 让 "/" 在真正的 rootfs 挂上来之前也能解析 (否则
     * vfs_lookup_at(cwd, "/") 会找不到根)。它 nlink=1, 不会被 vfs_reap 回收。
     */
    struct inode *root = vfs_inode_alloc(VFS_DIR, 0755u, &vfs_empty_inode_ops, NULL);
    if (root == NULL)
        panic("vfs_init: cannot allocate root inode");
    vfs_inode_mark_linked(root);

    g_root = vfs_dentry_alloc("/", root, NULL);
    if (g_root == NULL)
        panic("vfs_init: cannot allocate root dentry");

    vfs_inode_put(root);             /* 引用转交给根 dentry */

    g_vfs_initialized = true;
}

int vfs_mount(const char *path, struct inode *root_inode, const char *fs_name,
              uint64_t flags)
{
    if (path == NULL || root_inode == NULL || fs_name == NULL)
        return BANIX_EINVAL;

    /* 挂载点必须是目录 */
    if (!BANIX_S_ISDIR(root_inode->type))
        return BANIX_ENOTDIR;

    /*
     * 被挂载的根 inode 至少要有 1 个链接 (挂载点自己就是它的一个名字)。
     * 文件系统忘了置 nlink 时这里补上 —— 否则 vfs_reap 会把一个**正在被挂载**
     * 的根当成垃圾回收掉。
     */
    vfs_inode_mark_linked(root_inode);

    uint64_t lk = spin_lock_irqsave(&g_vfs_lock);
    if (g_mount_count >= VFS_MOUNT_MAX) {
        spin_unlock_irqrestore(&g_vfs_lock, lk);
        return BANIX_ENOSPC;
    }
    spin_unlock_irqrestore(&g_vfs_lock, lk);

    if (path_is_root(path)) {
        /* 把文件系统变成根 */
        if (g_root_fs_mounted)
            return BANIX_EBUSY;

        struct dentry *nr = vfs_dentry_alloc("/", root_inode, NULL);
        if (nr == NULL)
            return BANIX_ENOMEM;

        lk = spin_lock_irqsave(&g_vfs_lock);
        struct dentry *old = g_root;
        g_root = nr;
        g_mounts[g_mount_count].root       = nr;
        g_mounts[g_mount_count].root_inode = root_inode;
        g_mounts[g_mount_count].fs_name    = fs_name;
        g_mounts[g_mount_count].flags      = flags;
        g_mounts[g_mount_count].next       = NULL;
        g_mount_count++;
        g_root_fs_mounted = true;
        spin_unlock_irqrestore(&g_vfs_lock, lk);

        root_inode->sb = &g_mounts[g_mount_count - 1];

        if (old != NULL) {
            /* 占位根: 它没有 parent, 放掉树的那份引用即释放 */
            old->parent = NULL;
            vfs_dentry_put(old);
        }
        return BANIX_OK;
    }

    /* 非根挂载: 挂载点必须已存在且是目录 */
    struct dentry *mp = NULL;
    int rc = vfs_lookup_at(NULL, path, &mp);
    if (rc != BANIX_OK)
        return rc;

    if (!BANIX_S_ISDIR(mp->inode->type)) {
        vfs_dentry_put(mp);
        return BANIX_ENOTDIR;
    }

    lk = spin_lock_irqsave(&g_vfs_lock);
    bool busy = dentry_is_mount_root_locked(mp);
    spin_unlock_irqrestore(&g_vfs_lock, lk);
    if (busy) {
        vfs_dentry_put(mp);
        return BANIX_EBUSY;
    }

    /*
     * 把挂载点 dentry **本身**变成新文件系统的根 —— 只把它的 inode 换掉。
     *
     * 【为什么不能 detach + 释放旧的挂载点 dentry】(踩过, 不要改回去)
     * vfs.h 冻结契约允许文件系统把 dentry 缓存下来 ("或直接返回它自己缓存的那
     * 一个"): ramfs 就把每个子项的 dentry 存进它自己的子记录里, lookup 时原样
     * 返回。如果我在这里把挂载点 dentry 摘链并释放, 文件系统那边就留下**悬空
     * 指针**; 之后任何一次 kmalloc 都可能复用那块内存 (实测就是紧接着的
     * mkdir -> vfs_dentry_alloc), 于是 dentry 树的字段被踩, 表现为完全不相干的
     * 地方报 refcount 下溢。
     * 复用同一个对象还顺带让"经文件系统自己的 lookup 解析这个挂载点"也得到
     * 正确的挂载根 (名字的语义本就该如此)。
     */
    struct inode *old_inode = mp->inode;

    vfs_inode_get(root_inode);          /* dentry 现在引用新文件系统的根 */
    mp->inode = root_inode;
    vfs_inode_put(old_inode);           /* 放掉对旧 inode 的引用 */

    lk = spin_lock_irqsave(&g_vfs_lock);
    g_mounts[g_mount_count].root       = mp;
    g_mounts[g_mount_count].root_inode = root_inode;
    g_mounts[g_mount_count].fs_name    = fs_name;
    g_mounts[g_mount_count].flags      = flags;
    g_mounts[g_mount_count].next       = NULL;
    g_mount_count++;
    spin_unlock_irqrestore(&g_vfs_lock, lk);

    root_inode->sb = &g_mounts[g_mount_count - 1];

    vfs_dentry_put(mp);              /* 放掉 lookup 给我们的那份引用 (树那份留着) */
    return BANIX_OK;
}

/* ------------------------------------------------------------------ */
/* 延迟删除的收尾                                                      */
/* ------------------------------------------------------------------ */

void vfs_reap(void)
{
    struct inode_node *dead = NULL;

    /*
     * 第一步 (持锁): 把 (nlink==0 && refcount==0) 的 inode 从表里摘到本地链上。
     * 只改链表指针, 不 kfree、不回调文件系统 —— 临界区保持极短。
     */
    uint64_t flags = spin_lock_irqsave(&g_vfs_lock);
    struct inode_node **pp = &g_inodes;
    while (*pp != NULL) {
        struct inode_node *n = *pp;
        if (n->in.nlink == 0 && n->in.refcount == 0) {
            *pp = n->next;
            n->next = dead;
            dead = n;
        } else {
            pp = &n->next;
        }
    }
    spin_unlock_irqrestore(&g_vfs_lock, flags);

    /*
     * 第二步 (不持锁): 交给文件系统的 iops->evict 归还 priv 与数据页, 再释放
     * inode 外壳。放在锁外是因为 evict 可能要归还 PMM 页 (不允许在持锁时做),
     * 也可能走各文件系统自己的锁。返回值按契约忽略 (释放路径不应失败)。
     */
    while (dead != NULL) {
        struct inode_node *n = dead;
        dead = dead->next;

        if (n->in.iops != NULL && n->in.iops->evict != NULL)
            (void)n->in.iops->evict(&n->in);

        kfree(n);
    }
}

/* ------------------------------------------------------------------ */
/* 引用账目诊断 (vfs_dump_refs)                                        */
/*                                                                     */
/* 供 selftest 在 vfs_reap() 前后对账用, **不进任何正常路径**。           */
/* 名字未写进 vfs.h (接口已冻结), 调用方自行 extern 声明:                 */
/*     void vfs_dump_refs(void);                                        */
/*                                                                     */
/* 不持 VFS 锁打印: kprintf 自己会取锁并轮询写串口, 在持锁时打印既慢又给   */
/* 锁序添麻烦。这里只取一次链表头, 之后无锁遍历 —— 成立的前提是"诊断只在  */
/* selftest 的单线程时刻调用, 没有并发的增删"。违反这个前提时输出可能不    */
/* 一致, 但绝不会破坏结构 (只读)。                                      */
/* ------------------------------------------------------------------ */

/* 打印深度上限常量已不需要: 全局 dentry 表是平铺遍历, 不做递归。 */

void vfs_dump_refs(void);

void vfs_dump_refs(void)
{
    uint64_t ii, id, di, dd;
    struct inode_node *n;
    struct dentry_node *dn;

    uint64_t flags = spin_lock_irqsave(&g_vfs_lock);
    ii = g_inode_ref_inc;
    id = g_inode_ref_dec;
    di = g_dentry_ref_inc;
    dd = g_dentry_ref_dec;
    n = g_inodes;
    dn = g_dentries;
    spin_unlock_irqrestore(&g_vfs_lock, flags);

    /* 累加真实 refcount 之和, 与计数器 net 对账 (两者必须相等) */
    uint64_t inode_sum = 0;
    for (struct inode_node *k = n; k != NULL; k = k->next) {
        if (k->in.refcount > 0)
            inode_sum += (uint64_t)k->in.refcount;
    }

    uint64_t dentry_sum = 0;
    uint64_t dentry_unlinked = 0;
    for (struct dentry_node *k = dn; k != NULL; k = k->next) {
        if (k->d.refcount > 0)
            dentry_sum += (uint64_t)k->d.refcount;
        if (k->d.parent == NULL)
            dentry_unlinked++;       /* 活着但没挂进树: fs 缓存中/尚未 lookup */
    }

    kprintf("[vfsrefs] inode refs: inc=%lu dec=%lu net=%ld | live-sum=%lu %s\n",
            (unsigned long)ii, (unsigned long)id, (long)(ii - id),
            (unsigned long)inode_sum,
            (ii - id == inode_sum) ? "OK" : "MISMATCH");
    kprintf("[vfsrefs] dentry refs: inc=%lu dec=%lu net=%ld | live-sum=%lu "
            "(unlinked=%lu) %s\n",
            (unsigned long)di, (unsigned long)dd, (long)(di - dd),
            (unsigned long)dentry_sum, (unsigned long)dentry_unlinked,
            (di - dd == dentry_sum) ? "OK" : "MISMATCH");

    /* inode 表: 逐条打印 (含尚未挂到任何 dentry、refcount 为 0 的"有名无引用"态) */
    for (; n != NULL; n = n->next) {
        const struct inode *in = &n->in;
        kprintf("[vfsrefs] inode %p ino=%lu type=0x%x rc=%d nlink=%d zombie=%d\n",
                (const void *)in, (unsigned long)in->ino,
                (unsigned)in->type, in->refcount, in->nlink,
                in->zombie ? 1 : 0);
    }

    /* 全部 dentry (含未挂链的); parent=0 的那几条就是"活着但不在树里"的对象 */
    for (; dn != NULL; dn = dn->next) {
        const struct dentry *d = &dn->d;
        const struct inode *in = d->inode;
        kprintf("[vfsrefs] dentry %p name='%s' rc=%d parent=%p "
                "ino=%lu nlink=%d zombie=%d\n",
                (const void *)d, d->name, d->refcount, (const void *)d->parent,
                (unsigned long)((in != NULL) ? in->ino : 0),
                (in != NULL) ? in->nlink : 0,
                (in != NULL && in->zombie) ? 1 : 0);
    }
}
