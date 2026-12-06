/*
 * Banix — ramfs / tmpfs / initramfs 解包 (阶段 5)
 *
 * 设计、格式、错误码与生命周期分工见 include/kernel/fs/ramfs.h 的注释 (那是契约)。
 * 这里只补充两处实现上的取舍:
 *
 * 1. **模块级"当前只读性"判定**: `inode->sb` 有值就以 `sb->flags` 为准 (权威),
 *    否则退回 inode 私有字段 —— 后者在创建子项时从父目录"当时的有效状态"继承。
 *    于是"先 create_root、后 vfs_mount、再 unpack"这个时序下, 无论 VFS 有没有给
 *    子 inode 填 sb, 只读判定都正确。
 *
 * 2. **建项时把 dentry 的创建放在最后一个可能失败的步骤之后**: 这样任何更早的失败
 *    都还没有 dentry 需要收拾, 于是本文件**从头到尾不需要调用 `vfs_dentry_detach`**
 *    —— 正好符合 vfs.h "dentry 树的一致性只在 VFS 一处维护" 的冻结契约。
 *
 * 注意 `struct inode.type` 存的是 **BANIX_S_IF\*** (vfs.c 里由 vfs_type_to_sif()
 * 转换), 不是 `enum vfs_type` —— 所以本文件一律用 BANIX_S_ISDIR()/BANIX_S_ISREG()
 * 判断; `enum vfs_type` 只出现在 vfs_inode_alloc() 的参数位置上。
 *
 * 错误码: 见 ramfs.h。所有失败都是负错误码 + 一行 kprintf 说明, 本文件**绝不 panic**。
 */

#include <kernel/fs/ramfs.h>

#include <banix/error.h>
#include <banix/fcntl.h>
#include <banix/stat.h>

#include <kernel/kheap.h>
#include <kernel/kprintf.h>
#include <kernel/kstring.h>
#include <kernel/paging.h>
#include <kernel/pmm.h>
#include <kernel/vfs.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define RAMFS_PAGE_SIZE  4096ull
#define RAMFS_ROOT_MODE  0755u
/*
 * 权限位掩码 = **VFS 自己用的那 12 位** (vfs.c: `in->mode = mode & 0x0FFFu`)。
 * 刻意不再收窄成 0777: 那会多丢一层 setuid/setgid/sticky, 而阶段 6 的 spawn/exec
 * 依赖可执行位、将来还要依赖 setuid。这里只做与 VFS 完全相同的事。
 */
#define RAMFS_PERM_MASK  0x0FFFu

/* ------------------------------------------------------------------ priv */

/* 目录的一条子项: 只存 dentry —— 名字在 dentry->name, inode 在 dentry->inode。 */
struct ramfs_child {
    struct dentry      *dentry;
    struct ramfs_child *next;
};

struct ramfs_priv {
    /* --- 目录 --- */
    struct ramfs_child *children;        /* 按创建顺序; readdir 的序号就是下标 */
    struct ramfs_child *children_tail;
    uint64_t            child_count;
    /*
     * 父目录 inode, 只用于合成 readdir 的 ".." (根目录为 NULL -> ".." 指向自身,
     * 这是 POSIX 的规定)。不需要额外引用: 目录非空时父目录不可能被 rmdir 掉,
     * 而本目录存在就意味着父目录的 children 里挂着我们, 所以父 inode 一定还活着。
     */
    struct inode       *parent;

    /* --- 文件数据 (连续缓冲) --- */
    uint8_t  *data;                      /* kheap 指针, 或 PMM 页的 HHDM 别名 */
    uint64_t  data_phys;                 /* != 0 => 数据来自 pmm_alloc_pages */
    uint64_t  data_pages;
    uint64_t  data_cap;                  /* 容量 (kheap: 精确字节; pmm: pages*4096) */
    uint64_t  data_len;                  /* 有效字节 */

    /* --- 只读判定 ---
     * p->sb 是这个 inode 所属的挂载 (从父目录继承)。用它而不是"创建时快照":
     * 挂载标志后来被改成只读 (remount) 也能立刻反映。p->readonly 只是"当时还没有
     * 挂载"时的兜底值。 */
    struct mount      *sb;
    bool               readonly;
};

static struct ramfs_priv *priv_of(struct inode *in)
{
    return (in != NULL) ? (struct ramfs_priv *)in->priv : NULL;
}

/*
 * 前向声明: dir_add 要用两张 inode_ops 表 (它们在文件后半部分才定义),
 * ramfs_dir_read 要用 dir_readdir_raw。都是 static, 只在本编译单元内可见。
 */
static const struct inode_ops ramfs_dir_iops;
static const struct inode_ops ramfs_file_iops;
static int dir_readdir_raw(struct inode *dir, uint64_t index, struct vfs_dirent *out);
static int ramfs_inode_evict(struct inode *in);

/*
 * 有效只读性, 三级判定:
 *   1. inode->sb 有值 -> 直接看它的 flags (根 inode 由 vfs_mount 填 sb);
 *   2. 否则看 priv->sb (子项从父目录继承下来的挂载) -> **动态**反映挂载标志,
 *      因此 remount 成只读之后, 已经打开的 fd 再写也会立刻 EROFS;
 *   3. 都没有 (还没挂载就建好的 inode) -> 用创建时继承的快照值兜底。
 */
static bool inode_is_ro(struct inode *in)
{
    if (in == NULL)
        return false;
    if (in->sb != NULL)
        return (in->sb->flags & VFS_MS_RDONLY) != 0;
    struct ramfs_priv *p = priv_of(in);
    if (p == NULL)
        return false;
    if (p->sb != NULL)
        return (p->sb->flags & VFS_MS_RDONLY) != 0;
    return p->readonly;
}

static void sync_size(struct inode *in)
{
    struct ramfs_priv *p = priv_of(in);
    if (in != NULL && p != NULL)
        in->size = p->data_len;
}

/* ------------------------------------------------------------------ 文件数据缓冲 */

static void data_free_current(struct ramfs_priv *p)
{
    if (p->data == NULL)
        return;
    if (p->data_phys != 0)
        pmm_free_pages(p->data_phys, p->data_pages);
    else
        kfree(p->data);
    p->data = NULL;
    p->data_phys = 0;
    p->data_pages = 0;
    p->data_cap = 0;
}

static void data_release(struct ramfs_priv *p)
{
    data_free_current(p);
    p->data_len = 0;
}

/* 容量不够就扩容。cap < 4 KiB 用 kheap (整块清零, 不漏堆里旧数据),
   cap >= 4 KiB 用 pmm_alloc_pages (PMM 保证已清零), 用 HHDM 别名访问。 */
static int data_reserve(struct ramfs_priv *p, uint64_t need)
{
    if (need <= p->data_cap)
        return BANIX_OK;
    if (need > (1ull << 40))                 /* 荒唐大小: 直接拒, 别去试分配 */
        return BANIX_ENOMEM;

    uint64_t cap = (p->data_cap != 0) ? p->data_cap : 64;
    while (cap < need) {
        if (cap > (1ull << 39)) { cap = need; break; }
        cap <<= 1;
    }
    if (cap < need)
        cap = need;

    if (cap < RAMFS_PAGE_SIZE) {
        uint8_t *nb = kmalloc((size_t)cap);
        if (nb == NULL)
            return BANIX_ENOMEM;
        memset(nb, 0, (size_t)cap);
        if (p->data != NULL && p->data_len != 0)
            memcpy(nb, p->data, (size_t)p->data_len);
        data_free_current(p);                /* cap<4096 => 旧缓冲一定是 kheap */
        p->data = nb;
        p->data_cap = cap;
        return BANIX_OK;
    }

    uint64_t pages = (cap + RAMFS_PAGE_SIZE - 1) / RAMFS_PAGE_SIZE;
    uint64_t phys = pmm_alloc_pages(pages);
    if (phys == 0)
        return BANIX_ENOMEM;
    uint8_t *va = (uint8_t *)(uintptr_t)paging_phys_to_virt(phys);   /* 已清零 */
    if (p->data != NULL && p->data_len != 0)
        memcpy(va, p->data, (size_t)p->data_len);
    data_free_current(p);
    p->data = va;
    p->data_phys = phys;
    p->data_pages = pages;
    p->data_cap = pages * RAMFS_PAGE_SIZE;
    return BANIX_OK;
}

/* 改长度: 变长先扩容并清零中间空洞; 缩短把尾巴清零 (避免缩短再写回时读到旧内容)。 */
static int data_truncate(struct ramfs_priv *p, uint64_t newlen)
{
    if (newlen > p->data_len) {
        int rc = data_reserve(p, newlen);
        if (rc != BANIX_OK)
            return rc;
        memset(p->data + p->data_len, 0, (size_t)(newlen - p->data_len));
    } else if (newlen < p->data_len) {
        if (p->data != NULL)
            memset(p->data + newlen, 0, (size_t)(p->data_len - newlen));
    }
    p->data_len = newlen;
    return BANIX_OK;
}

/* ------------------------------------------------------------------ file_ops

 * offset 归 fops 自己读写 (vfs.h 冻结契约): read/write 从 f->offset 开始并推进它,
 * seek 改写它; 目录读把 f->offset 当条目序号。 */

static int ramfs_open(struct inode *in, struct file *f)
{
    if (in == NULL || f == NULL)
        return BANIX_EINVAL;
    struct ramfs_priv *p = priv_of(in);
    if (p == NULL)
        return BANIX_EINVAL;

    uint32_t acc = f->flags & BANIX_O_ACCMODE;
    bool want_write = (acc == BANIX_O_WRONLY) || (acc == BANIX_O_RDWR);

    if (BANIX_S_ISDIR(in->type)) {
        if (want_write)
            return BANIX_EISDIR;
        f->offset = 0;
        return BANIX_OK;
    }
    if (!BANIX_S_ISREG(in->type))
        return BANIX_EINVAL;

    /*
     * 可执行性判定入口 (阶段 6 的 spawn/exec 用)。冻结的 banix/fcntl.h 目前**没有**
     * O_EXEC, 所以这段用 #ifdef 保护: 标志一加上, ramfs 立刻按它拒绝不可执行对象,
     * 不需要再改本文件。调用方也可以直接调 ramfs_inode_can_exec()。
     */
#ifdef BANIX_O_EXEC
    if ((f->flags & BANIX_O_EXEC) != 0 && !ramfs_inode_can_exec(in))
        return BANIX_EACCES;
#endif

    if (want_write && inode_is_ro(in))
        return BANIX_EROFS;

    /* 冻结 API 里没有 truncate 钩子, 所以 O_TRUNC 在这里处理 (仅可写打开)。 */
    if ((f->flags & BANIX_O_TRUNC) != 0 && want_write) {
        data_release(p);
        sync_size(in);
    }
    /* O_APPEND / O_AT_END 只影响初始偏移; O_APPEND 的"每次写到末尾"在 write 里。
       (即使 VFS 也代劳一次 seek(END), 结果相同, 幂等。) */
    if ((f->flags & (BANIX_O_APPEND | BANIX_O_AT_END)) != 0)
        f->offset = p->data_len;
    else
        f->offset = 0;

    return BANIX_OK;
}

static long ramfs_read(struct file *f, void *buf, size_t n)
{
    if (f == NULL || f->inode == NULL)
        return BANIX_EINVAL;
    struct inode *in = f->inode;
    if (!BANIX_S_ISREG(in->type))
        return BANIX_EISDIR;                 /* 目录读走 ramfs_dir_read */
    struct ramfs_priv *p = priv_of(in);
    if (p == NULL)
        return BANIX_EINVAL;
    if (n == 0)
        return 0;
    if (buf == NULL)
        return BANIX_EINVAL;
    if (p->data == NULL || f->offset >= p->data_len)
        return 0;

    uint64_t avail = p->data_len - f->offset;
    size_t cnt = ((uint64_t)n < avail) ? n : (size_t)avail;
    memcpy(buf, p->data + f->offset, cnt);
    f->offset += cnt;
    return (long)cnt;
}

static long ramfs_write(struct file *f, const void *buf, size_t n)
{
    if (f == NULL || f->inode == NULL)
        return BANIX_EINVAL;
    struct inode *in = f->inode;
    if (!BANIX_S_ISREG(in->type))
        return BANIX_EISDIR;
    if (inode_is_ro(in))
        return BANIX_EROFS;
    if (n == 0)
        return 0;
    if (buf == NULL)
        return BANIX_EINVAL;
    struct ramfs_priv *p = priv_of(in);
    if (p == NULL)
        return BANIX_EINVAL;

    /* O_APPEND: 本次写到末尾 (而不是 f->offset)。 */
    uint64_t off = ((f->flags & BANIX_O_APPEND) != 0) ? p->data_len : f->offset;
    if (off > UINT64_MAX - (uint64_t)n)
        return BANIX_EINVAL;
    uint64_t end = off + (uint64_t)n;

    int rc = data_reserve(p, end);
    if (rc != BANIX_OK)
        return rc;
    if (off > p->data_len)                   /* 空洞必须清零 */
        memset(p->data + p->data_len, 0, (size_t)(off - p->data_len));
    memcpy(p->data + off, buf, n);
    if (end > p->data_len)
        p->data_len = end;
    sync_size(in);
    f->offset = end;
    return (long)n;
}

static long ramfs_seek(struct file *f, long off, int whence)
{
    if (f == NULL || f->inode == NULL)
        return BANIX_EINVAL;
    if (!BANIX_S_ISREG(f->inode->type))
        return BANIX_ESPIPE;                 /* 目录有它自己的 seek (按条目序号) */
    struct ramfs_priv *p = priv_of(f->inode);
    if (p == NULL)
        return BANIX_EINVAL;

    int64_t base;
    switch (whence) {
    case BANIX_SEEK_SET: base = 0; break;
    case BANIX_SEEK_CUR: base = (int64_t)f->offset; break;
    case BANIX_SEEK_END: base = (int64_t)p->data_len; break;
    default:             return BANIX_EINVAL;
    }
    int64_t newoff = base + (int64_t)off;
    if (newoff < 0)
        return BANIX_EINVAL;
    f->offset = (uint64_t)newoff;
    return (long)newoff;
}

static int ramfs_close(struct inode *in, struct file *f)
{
    (void)in;
    (void)f;
    /* 数据不在这里释放: inode 可能仍被别的引用持有 (延迟删除)。 */
    return BANIX_OK;
}

static int ramfs_ioctl(struct file *f, unsigned cmd, void *arg)
{
    (void)f;
    (void)cmd;
    (void)arg;
    return BANIX_ENOTTY;
}

/* 目录读: 一次一条 banix_dirent, f->offset 当条目序号, 越界返回 0 (目录结束)。 */
static long ramfs_dir_read(struct file *f, void *buf, size_t n)
{
    if (f == NULL || f->inode == NULL || buf == NULL)
        return BANIX_EINVAL;
    if (!BANIX_S_ISDIR(f->inode->type))
        return BANIX_ENOTDIR;
    if (n < sizeof(struct banix_dirent))
        return BANIX_EINVAL;

    struct vfs_dirent de;
    memset(&de, 0, sizeof(de));
    int rc = dir_readdir_raw(f->inode, f->offset, &de);
    if (rc == BANIX_ENOENT)
        return 0;                            /* 序号越界 = 目录结束 */
    if (rc != BANIX_OK)
        return rc;

    struct banix_dirent *out = (struct banix_dirent *)buf;
    memset(out, 0, sizeof(*out));
    out->d_ino = de.ino;
    out->d_type = de.type;                   /* vfs_dirent.type 也是 BANIX_S_IF* */
    out->d_reclen = (uint32_t)sizeof(*out);
    out->d_namlen = (uint32_t)strlen(de.name);
    size_t k = 0;
    while (de.name[k] != '\0' && (k + 1) < sizeof(out->d_name)) {
        out->d_name[k] = de.name[k];
        k++;
    }
    out->d_name[k] = '\0';

    f->offset++;
    return (long)sizeof(*out);
}

/* 目录 seek: 只支持 SET/CUR (相对条目序号); SEEK_END 对目录无意义 -> ESPIPE。 */
static long ramfs_dir_seek(struct file *f, long off, int whence)
{
    if (f == NULL)
        return BANIX_EINVAL;
    int64_t base;
    switch (whence) {
    case BANIX_SEEK_SET: base = 0; break;
    case BANIX_SEEK_CUR: base = (int64_t)f->offset; break;
    default:             return BANIX_ESPIPE;
    }
    int64_t newoff = base + (int64_t)off;
    if (newoff < 0)
        return BANIX_EINVAL;
    f->offset = (uint64_t)newoff;
    return (long)newoff;
}

static const struct file_ops ramfs_file_fops = {
    .open  = ramfs_open,
    .read  = ramfs_read,
    .write = ramfs_write,
    .close = ramfs_close,
    .seek  = ramfs_seek,
    .ioctl = ramfs_ioctl,
};

static const struct file_ops ramfs_dir_fops = {
    .open  = ramfs_open,
    .read  = ramfs_dir_read,
    .close = ramfs_close,
    .seek  = ramfs_dir_seek,
};

/* ------------------------------------------------------------------ 名字与路径 */

/* 单段名字: 非空、≤ VFS_NAME_MAX、不含 '/' 与 NUL。 */
static int check_component(const char *name)
{
    if (name == NULL)
        return BANIX_EINVAL;
    size_t n = 0;
    while (name[n] != '\0') {
        if (name[n] == '/')
            return BANIX_EINVAL;
        n++;
        if (n > VFS_NAME_MAX)
            return BANIX_ENAMETOOLONG;
    }
    return (n == 0) ? BANIX_EINVAL : BANIX_OK;
}

static bool segment_is_dot(const uint8_t *s, uint32_t n)
{
    if (n == 1 && s[0] == '.')
        return true;
    if (n == 2 && s[0] == '.' && s[1] == '.')
        return true;
    return false;
}

/*
 * 清单里的名字 (相对路径): 非空、≤255 字节、不以 '/' 开头/结尾、无 NUL、无空段、
 * 无 "."/".." 段、每段 ≤ VFS_NAME_MAX、组件数 ≤ VFS_PATH_DEPTH_MAX。
 * 成功时 *depth_out 给出组件数。
 */
static int check_manifest_name(const uint8_t *name, uint32_t namelen, uint8_t *depth_out)
{
    if (namelen == 0)
        return BANIX_EINVAL;
    if (namelen > VFS_PATH_MAX - 1)
        return BANIX_ENAMETOOLONG;
    if (name[0] == '/')
        return BANIX_EINVAL;

    uint32_t seg = 0;      /* 当前段已见过的字节数 */
    uint32_t depth = 0;    /* 组件数 */

    for (uint32_t i = 0; i < namelen; i++) {
        uint8_t c = name[i];
        if (c == '\0')
            return BANIX_EINVAL;
        if (c == '/') {
            if (seg == 0)
                return BANIX_EINVAL;                     /* 空段 / 开头连续 / 结尾 */
            if (segment_is_dot(name + i - seg, seg))
                return BANIX_EINVAL;
            depth++;
            if (depth > VFS_PATH_DEPTH_MAX)
                return BANIX_ELOOP;
            seg = 0;
        } else {
            seg++;
            if (seg > VFS_NAME_MAX)
                return BANIX_ENAMETOOLONG;
        }
    }
    if (seg == 0)
        return BANIX_EINVAL;                             /* 末尾 '/' */
    if (segment_is_dot(name + namelen - seg, seg))
        return BANIX_EINVAL;
    depth++;
    if (depth > VFS_PATH_DEPTH_MAX)
        return BANIX_ELOOP;

    if (depth_out != NULL)
        *depth_out = (uint8_t)depth;
    return BANIX_OK;
}

/* 取相对路径的前 k 个组件 (1 <= k <= depth), 写进 out (NUL 结尾)。 */
static void path_prefix(const uint8_t *name, uint32_t namelen, uint8_t k, char *out)
{
    uint32_t seg = 1;
    uint32_t i = 0;
    for (; i < namelen; i++) {
        if (name[i] == '/') {
            if (seg == k)
                break;
            seg++;
        }
    }
    memcpy(out, name, i);
    out[i] = '\0';
}

/* 拆成父路径 ("a/b" 的父是 "a"; "x" 的父是 "") 与末段名。 */
static void split_path(const uint8_t *name, uint32_t namelen, char *parent, char *leaf)
{
    uint32_t cut = 0;
    bool found = false;
    for (uint32_t i = 0; i < namelen; i++) {
        if (name[i] == '/') {
            cut = i;
            found = true;
        }
    }
    if (!found) {
        parent[0] = '\0';
        memcpy(leaf, name, namelen);
        leaf[namelen] = '\0';
        return;
    }
    memcpy(parent, name, cut);
    parent[cut] = '\0';
    uint32_t ln = namelen - cut - 1;
    memcpy(leaf, name + cut + 1, ln);
    leaf[ln] = '\0';
}

/* ------------------------------------------------------------------ 目录子项链 */

static struct ramfs_child *dir_find_child(struct inode *dir, const char *name)
{
    struct ramfs_priv *dp = priv_of(dir);
    if (dp == NULL || name == NULL)
        return NULL;
    for (struct ramfs_child *c = dp->children; c != NULL; c = c->next) {
        if (c->dentry != NULL && c->dentry->name[0] != '\0' &&
            strcmp(c->dentry->name, name) == 0)
            return c;
    }
    return NULL;
}

static void child_unlink(struct ramfs_priv *dp, struct ramfs_child *target)
{
    struct ramfs_child **pp = &dp->children;
    while (*pp != NULL) {
        if (*pp == target) {
            *pp = target->next;
            if (dp->children_tail == target) {           /* 重算尾指针 */
                struct ramfs_child *t = dp->children;
                while (t != NULL && t->next != NULL)
                    t = t->next;
                dp->children_tail = t;
            }
            if (dp->child_count > 0)
                dp->child_count--;
            kfree(target);
            return;
        }
        pp = &(*pp)->next;
    }
}

/* ------------------------------------------------------------------ 原始目录操作 (不做只读/名字检查) */

/*
 * 在 dir 下新建一个子项 (inode + priv [+ 数据] + dentry + 挂进本文件的子项链)。
 *   type        VFS_REG / VFS_DIR (enum vfs_type, 交给 vfs_inode_alloc)
 *   mode        权限位 (已 mask)
 *   payload     可空; 非空时一次性写进新文件 (省一次扩容)
 * 已存在同名 -> EEXIST。
 *
 * 顺序是**刻意**的: dentry 在最后一个可能失败的步骤之后才创建 —— 于是前面任何失败
 * 都没有 dentry 需要收拾, 本文件因此永远不需要调用 vfs_dentry_detach (dentry 树
 * 只由 VFS 维护, 见 vfs.h)。挂链本身不可能失败 (节点已提前分配好)。
 *
 * refcount: vfs_inode_alloc 给 refcount=1 (本函数持有) 与 nlink=0 (这里设成 1);
 *           vfs_dentry_alloc 会对 inode 再取一次引用; 建好后本函数 vfs_inode_put
 *           放掉 alloc 那份, 让 dentry 成为持有者。
 */
static int dir_add(struct inode *dir, const char *name, enum vfs_type type, uint32_t mode,
                   const void *payload, uint64_t payload_len,
                   struct inode **out_inode, struct dentry **out_dentry)
{
    if (dir == NULL || name == NULL || !BANIX_S_ISDIR(dir->type))
        return BANIX_ENOTDIR;
    struct ramfs_priv *dp = priv_of(dir);
    if (dp == NULL)
        return BANIX_EINVAL;
    if (dir_find_child(dir, name) != NULL)
        return BANIX_EEXIST;

    const struct inode_ops *iops = (type == VFS_DIR) ? &ramfs_dir_iops : &ramfs_file_iops;
    const struct file_ops  *fops = (type == VFS_DIR) ? &ramfs_dir_fops : &ramfs_file_fops;

    struct inode *in = vfs_inode_alloc(type, mode, iops, fops);
    if (in == NULL)
        return BANIX_ENOMEM;

    struct ramfs_priv *p = kzalloc(sizeof(*p));
    if (p == NULL) {
        vfs_inode_put(in);
        return BANIX_ENOMEM;
    }
    in->priv = p;
    in->nlink = 1;
    in->size = 0;
    p->readonly = inode_is_ro(dir);          /* 创建时的只读快照 (兜底) */
    /* 继承挂载: 根 inode 的 sb 由 vfs_mount 填, 子项从这里拿到同一个 mount 指针,
       于是 remount 改标志时子项也能立刻看到。 */
    p->sb = (dir->sb != NULL) ? dir->sb : priv_of(dir)->sb;
    if (type == VFS_DIR)
        p->parent = dir;                     /* 供 readdir 合成 ".." (根为 NULL) */

    int rc = BANIX_OK;
    if (payload != NULL && payload_len != 0) {
        rc = data_reserve(p, payload_len);
        if (rc == BANIX_OK)
            rc = data_truncate(p, payload_len);
        if (rc == BANIX_OK) {
            memcpy(p->data, payload, (size_t)payload_len);
            in->size = payload_len;
        }
    }

    struct ramfs_child *node = NULL;
    if (rc == BANIX_OK) {
        node = kmalloc(sizeof(*node));
        if (node == NULL)
            rc = BANIX_ENOMEM;
    }

    struct dentry *d = NULL;
    if (rc == BANIX_OK) {
        d = vfs_dentry_alloc(name, in, NULL);   /* 挂链由 VFS 负责, parent 传 NULL */
        if (d == NULL)
            rc = BANIX_ENOMEM;
    }

    if (rc != BANIX_OK) {                       /* 尚无 dentry 需要收拾 (d == NULL) */
        if (node != NULL)
            kfree(node);
        data_release(p);
        in->priv = NULL;
        kfree(p);
        vfs_inode_put(in);
        return rc;
    }

    node->dentry = d;
    node->next = NULL;
    if (dp->children_tail != NULL)
        dp->children_tail->next = node;
    else
        dp->children = node;
    dp->children_tail = node;
    dp->child_count++;

    vfs_inode_put(in);                          /* 放掉 alloc 那份; 此后由 dentry 持有 */
    if (out_inode != NULL)
        *out_inode = in;
    if (out_dentry != NULL)
        *out_dentry = d;
    return BANIX_OK;
}

/*
 * 摘除子项。want_dir 决定是 unlink(文件) 还是 rmdir(目录):
 *   want_dir && 不是目录 -> ENOTDIR;  !want_dir && 是目录 -> EISDIR;
 *   want_dir && 非空 -> ENOTEMPTY。
 * 只做"摘掉自己目录链里的那一项 + nlink 递减" —— **不碰 dentry**
 * (vfs.h 冻结: 子 dentry 由 VFS 在 iops 返回 0 之后自己摘掉并放引用)。
 * nlink 归 0 置 zombie; 数据由 VFS 之后调 iops->evict 归还 (延迟删除)。
 *
 * out_dentry 非 NULL 时把被摘项的 dentry 交出来 —— 只给**解包回滚**用: 那种 dentry
 * 是本文件建的、VFS 从未见过, 不还给谁就再也没人摘, 会连 inode 一起漏掉。
 */
static int dir_remove_child_ex(struct inode *dir, const char *name, bool want_dir,
                               struct dentry **out_dentry)
{
    if (dir == NULL || name == NULL || !BANIX_S_ISDIR(dir->type))
        return BANIX_ENOTDIR;
    struct ramfs_priv *dp = priv_of(dir);
    if (dp == NULL)
        return BANIX_EINVAL;

    struct ramfs_child *c = dir_find_child(dir, name);
    if (c == NULL)
        return BANIX_ENOENT;
    struct dentry *d = c->dentry;
    struct inode *in = (d != NULL) ? d->inode : NULL;
    if (in == NULL)
        return BANIX_ENOENT;

    if (want_dir) {
        if (!BANIX_S_ISDIR(in->type))
            return BANIX_ENOTDIR;
        struct ramfs_priv *sp = priv_of(in);
        if (sp != NULL && sp->children != NULL)
            return BANIX_ENOTEMPTY;
    } else {
        if (BANIX_S_ISDIR(in->type))
            return BANIX_EISDIR;
    }

    child_unlink(dp, c);                        /* 只摘自己的链; dentry 留给 VFS */
    if (in->nlink > 0)
        in->nlink--;
    if (in->nlink == 0)
        in->zombie = true;
    if (out_dentry != NULL)
        *out_dentry = d;
    return BANIX_OK;
}

/* 公开(iops)路径: dentry 交给 VFS 摘。 */
static int dir_remove_child(struct inode *dir, const char *name, bool want_dir)
{
    return dir_remove_child_ex(dir, name, want_dir, NULL);
}

static int dir_readdir_raw(struct inode *dir, uint64_t index, struct vfs_dirent *out)
{
    if (dir == NULL || out == NULL || !BANIX_S_ISDIR(dir->type))
        return BANIX_EINVAL;
    struct ramfs_priv *dp = priv_of(dir);
    if (dp == NULL)
        return BANIX_ENOENT;

    /*
     * 每个目录的固有条目: 第 0 条 "." (自身), 第 1 条 ".." (父目录; 根指向自身)。
     * 与 ext2 的真实条目、以及 POSIX 的 ls -a / cd .. 行为保持一致。
     * (路径解析里的 "."/".." 由 VFS 的 path.c 处理, 不查这里 —— 两件事互不影响。)
     */
    if (index == 0) {
        out->ino  = dir->ino;
        out->type = BANIX_S_IFDIR;
        out->name[0] = '.';
        out->name[1] = '\0';
        return BANIX_OK;
    }
    if (index == 1) {
        struct inode *up = (dp->parent != NULL) ? dp->parent : dir;   /* 根的 .. = 自己 */
        out->ino  = up->ino;
        out->type = BANIX_S_IFDIR;
        out->name[0] = '.';
        out->name[1] = '.';
        out->name[2] = '\0';
        return BANIX_OK;
    }

    uint64_t want = index - 2;               /* 真实条目从序号 2 开始 */
    uint64_t i = 0;
    for (struct ramfs_child *c = dp->children; c != NULL; c = c->next, i++) {
        if (i != want)
            continue;
        struct dentry *d = c->dentry;
        struct inode *in = (d != NULL) ? d->inode : NULL;
        if (d == NULL || in == NULL)
            return BANIX_ENOENT;
        out->ino = in->ino;
        out->type = in->type;                /* 已经是 BANIX_S_IF* */
        size_t k = 0;
        while (k < VFS_NAME_MAX && d->name[k] != '\0') {
            out->name[k] = d->name[k];
            k++;
        }
        out->name[k] = '\0';
        return BANIX_OK;
    }
    return BANIX_ENOENT;                     /* 序号越界 = 目录结束 */
}

/* 按相对路径找目录 (可选逐级创建); *rc 给出错误原因。 */
static struct inode *path_walk_dir(struct inode *root, const char *path, bool create, int *rc)
{
    if (rc != NULL)
        *rc = BANIX_OK;
    if (root == NULL || path == NULL)
        return NULL;

    struct inode *cur = root;
    const char *s = path;

    while (*s != '\0') {
        char comp[VFS_NAME_MAX + 1];
        size_t n = 0;
        while (s[n] != '\0' && s[n] != '/') {
            if (n >= VFS_NAME_MAX) {
                if (rc != NULL)
                    *rc = BANIX_ENAMETOOLONG;
                return NULL;
            }
            comp[n] = s[n];
            n++;
        }
        comp[n] = '\0';
        if (n == 0) {
            if (rc != NULL)
                *rc = BANIX_EINVAL;
            return NULL;
        }

        struct ramfs_child *c = dir_find_child(cur, comp);
        if (c != NULL) {
            struct inode *in = (c->dentry != NULL) ? c->dentry->inode : NULL;
            if (in == NULL || !BANIX_S_ISDIR(in->type)) {
                if (rc != NULL)
                    *rc = BANIX_ENOTDIR;
                return NULL;
            }
            cur = in;
        } else if (create) {
            struct inode *nd = NULL;
            int addrc = dir_add(cur, comp, VFS_DIR, RAMFS_ROOT_MODE, NULL, 0, &nd, NULL);
            if (addrc != BANIX_OK) {
                if (rc != NULL)
                    *rc = addrc;
                return NULL;
            }
            cur = nd;
        } else {
            if (rc != NULL)
                *rc = BANIX_ENOENT;
            return NULL;
        }

        s += n;
        if (*s == '/')
            s++;
    }
    return cur;
}

/* ------------------------------------------------------------------ iops (对外: 名字 + 只读检查) */

static int ramfs_iop_lookup(struct inode *dir, const char *name, struct dentry **out)
{
    int rc = check_component(name);
    if (rc != BANIX_OK)
        return rc;
    if (dir == NULL || !BANIX_S_ISDIR(dir->type))
        return BANIX_ENOTDIR;
    struct ramfs_child *c = dir_find_child(dir, name);
    if (c == NULL)
        return BANIX_ENOENT;
    if (out != NULL)
        *out = c->dentry;                    /* dentry 的引用计数由 VFS 管 (vfs.h) */
    return BANIX_OK;
}

static int ramfs_iop_create(struct inode *dir, const char *name, uint32_t mode,
                            struct dentry **out)
{
    int rc = check_component(name);
    if (rc != BANIX_OK)
        return rc;
    if (inode_is_ro(dir))
        return BANIX_EROFS;
    struct dentry *d = NULL;
    rc = dir_add(dir, name, VFS_REG, mode & RAMFS_PERM_MASK, NULL, 0, NULL, &d);
    if (rc != BANIX_OK)
        return rc;
    if (out != NULL)
        *out = d;
    return BANIX_OK;
}

static int ramfs_iop_unlink(struct inode *dir, const char *name)
{
    int rc = check_component(name);
    if (rc != BANIX_OK)
        return rc;
    if (inode_is_ro(dir))
        return BANIX_EROFS;
    return dir_remove_child(dir, name, false);
}

static int ramfs_iop_mkdir(struct inode *dir, const char *name, uint32_t mode)
{
    int rc = check_component(name);
    if (rc != BANIX_OK)
        return rc;
    if (inode_is_ro(dir))
        return BANIX_EROFS;
    return dir_add(dir, name, VFS_DIR, mode & RAMFS_PERM_MASK, NULL, 0, NULL, NULL);
}

static int ramfs_iop_rmdir(struct inode *dir, const char *name)
{
    int rc = check_component(name);
    if (rc != BANIX_OK)
        return rc;
    if (inode_is_ro(dir))
        return BANIX_EROFS;
    return dir_remove_child(dir, name, true);
}

static int ramfs_iop_readdir(struct inode *dir, uint64_t index, struct vfs_dirent *out)
{
    return dir_readdir_raw(dir, index, out);
}

/* 每个 inode 的私有资源都在这里归还 (vfs.h: iops->evict, 在 inode 释放之前调)。
   只在本编译单元内可见 —— 它通过两张 iops 表的 evict 槽位被调用, 不需要对外暴露。 */
static int ramfs_inode_evict(struct inode *in)
{
    if (in == NULL)
        return BANIX_OK;
    struct ramfs_priv *p = priv_of(in);
    if (p == NULL)
        return BANIX_OK;

    if (BANIX_S_ISDIR(in->type) && p->children != NULL) {
        /* 正常路径不会发生 (非空目录不能 rmdir); 真发生了就把本文件分配的链节点收掉,
           并把问题打出来。dentry 归 VFS, 这里不碰。 */
        uint64_t n = 0;
        while (p->children != NULL) {
            struct ramfs_child *c = p->children;
            p->children = c->next;
            kfree(c);
            n++;
        }
        p->children_tail = NULL;
        p->child_count = 0;
        kprintf("ramfs: warning: evicting a non-empty directory (ino=%llu, %llu entries)\n",
                (unsigned long long)in->ino, (unsigned long long)n);
    }

    data_release(p);                          /* 文件数据: kheap 缓冲或 PMM 页 */

    kfree(p);
    in->priv = NULL;
    return BANIX_OK;
}

static const struct inode_ops ramfs_dir_iops = {
    .lookup  = ramfs_iop_lookup,
    .create  = ramfs_iop_create,
    .unlink  = ramfs_iop_unlink,
    .mkdir   = ramfs_iop_mkdir,
    .rmdir   = ramfs_iop_rmdir,
    .evict   = ramfs_inode_evict,
    .readdir = ramfs_iop_readdir,
};

/* 普通文件: 没有目录操作; 但 evict 必须有, 否则数据页/缓冲永远不还。 */
static const struct inode_ops ramfs_file_iops = {
    .evict   = ramfs_inode_evict,
};

/* ------------------------------------------------------------------ 冻结接口: 根 / 挂载 / 释放 */

/*
 * 可执行性判定点 —— ramfs 侧**唯一**的"这个 inode 现在能不能执行"入口。
 *
 * 阶段 6 权限模型是 root-only, 所以**恒允许**; 判定点已就位, 将来加用户时只改这里,
 * spawn/exec 调用方一行都不用动 (见 ramfs.h 的说明)。
 */
bool ramfs_inode_can_exec(const struct inode *in)
{
    if (in == NULL)
        return false;
    if (!BANIX_S_ISREG(in->type))
        return false;                        /* 目录 / 设备 / 管道 不可执行 */
    if (in->priv == NULL)
        return false;                        /* 不是 ramfs 管的 inode */

    /*
     * 阶段 6: 恒允许。将来引入 uid/gid 或 capability 时, 在这里加判断即可, 例如
     *     if ((in->mode & 0111u) == 0u && !caller_is_root()) return false;
     * 返回值语义: true = 可执行; false = 调用方回 -BANIX_EACCES。
     * 只读挂载**不是**拒绝理由 (执行只需要读权限)。
     */
    return true;
}

int ramfs_create_root(struct inode **out)
{
    if (out == NULL)
        return BANIX_EINVAL;

    struct inode *in = vfs_inode_alloc(VFS_DIR, RAMFS_ROOT_MODE,
                                       &ramfs_dir_iops, &ramfs_dir_fops);
    if (in == NULL)
        return BANIX_ENOMEM;

    struct ramfs_priv *p = kzalloc(sizeof(*p));
    if (p == NULL) {
        vfs_inode_put(in);
        return BANIX_ENOMEM;
    }
    in->priv = p;
    in->nlink = 1;              /* vfs_inode_alloc 给的是 nlink=0, 这里必须自己设 */
    in->size = 0;
    p->readonly = false;        /* 只读与否在 vfs_mount 之后由 sb->flags 决定 */

    *out = in;
    return BANIX_OK;
}

int ramfs_mount_initramfs(const char *path, const void *image, size_t size, uint64_t flags)
{
    if (path == NULL)
        return BANIX_EINVAL;

    struct inode *root = NULL;
    int rc = ramfs_create_root(&root);
    if (rc != BANIX_OK)
        return rc;

    const char *fs_name = ((flags & VFS_MS_RDONLY) != 0) ? "ramfs" : "tmpfs";
    rc = vfs_mount(path, root, fs_name, flags);
    if (rc != BANIX_OK) {
        /* 挂载没成功: 刚建的根 inode 由我们完整回收 (evict 归还 priv, put 放引用)。 */
        root->nlink = 0;
        (void)ramfs_inode_evict(root);
        vfs_inode_put(root);
        return rc;
    }

    if (image == NULL)
        return BANIX_OK;

    rc = ramfs_unpack(image, size, root);
    if (rc != BANIX_OK)
        kprintf("ramfs: mount_initramfs(%s): unpack failed (%d); mount stays empty\n",
                path, rc);
    return rc;
}

/* ------------------------------------------------------------------ initramfs 清单 */

static uint16_t rd_u16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_u64(const uint8_t *p)
{
    return (uint64_t)rd_u32(p) | ((uint64_t)rd_u32(p + 4) << 32);
}

/* 解析出来的一个条目 (全部指向 image 内部, 不复制) */
struct ramfs_ent {
    uint32_t       type;
    uint32_t       mode;
    uint64_t       size;
    const uint8_t *name;
    uint32_t       namelen;
    const uint8_t *payload;
    uint8_t        depth;        /* 组件数 */
    bool           created;      /* 第二遍里是否真的建出来了 (回滚只删这些) */
    uint32_t       pre_mask;     /* bit i: 前 i+1 段组成的目录在解包**前**就存在 */
};

/* 第一遍: 全量格式校验 (+ 记录 pre_mask)。任何失败都发生在动树之前。 */
static int manifest_validate(const uint8_t *img, uint64_t size, uint32_t count,
                             struct inode *root, struct ramfs_ent *ents)
{
    uint64_t off = RAMFS_HDR_LEN;

    for (uint32_t i = 0; i < count; i++) {
        if (off + RAMFS_ENTRY_HDR_LEN > size)
            return BANIX_EINVAL;
        struct ramfs_ent *e = &ents[i];
        e->type    = rd_u32(img + off);
        e->mode    = rd_u32(img + off + 4);
        e->size    = rd_u64(img + off + 8);
        uint16_t namelen  = rd_u16(img + off + 16);
        uint16_t reserved = rd_u16(img + off + 18);
        off += RAMFS_ENTRY_HDR_LEN;

        if (reserved != 0)                                    /* 生成器恒写 0, 非 0 视为坏镜像 */
            return BANIX_EINVAL;
        if (e->type != RAMFS_ENTRY_FILE && e->type != RAMFS_ENTRY_DIR)
            return BANIX_EINVAL;
        if (namelen == 0 || off + namelen > size)
            return BANIX_EINVAL;
        e->name = img + off;
        e->namelen = namelen;
        off += namelen;

        uint8_t depth = 0;
        int rc = check_manifest_name(e->name, e->namelen, &depth);
        if (rc != BANIX_OK)
            return rc;
        e->depth = depth;

        if (e->type == RAMFS_ENTRY_DIR) {
            if (e->size != 0)                                 /* 目录不许带内容 */
                return BANIX_EINVAL;
            e->payload = NULL;
        } else {
            if (e->size > size - off)                         /* 内容越界 (off <= size 已保证) */
                return BANIX_EINVAL;
            e->payload = img + off;
            off += e->size;
        }

        e->created = false;
        e->pre_mask = 0;
        for (uint8_t k = 1; k < depth; k++) {                 /* 中间目录的前缀 */
            char prefix[VFS_PATH_MAX];
            path_prefix(e->name, e->namelen, k, prefix);
            int lrc = 0;
            if (path_walk_dir(root, prefix, false, &lrc) != NULL)
                e->pre_mask |= (1u << (k - 1));               /* 解包前就存在 */
        }
    }

    if (off != size)                                          /* 尾部多余字节 (同生成器) */
        return BANIX_EINVAL;
    return BANIX_OK;
}

/* 按路径删一个文件/目录 (回滚用; 忽略错误)。
 * 这里**必须**自己摘 dentry: 解包过程中建的 dentry 从来没交给 VFS (VFS 只在
 * lookup/create 的返回值上挂链), 所以 VFS 既不知道也不会替我们摘 —— 不摘就会
 * 让 dentry 持有的 inode 引用永远不减, 于是 inode + priv + 数据全都漏掉。
 * (与 vfs.h 的"unlink/rmdir 不要调 detach"不冲突: 那条针对 VFS 已经知道的 dentry。) */
static void remove_path_quiet(struct inode *root, const char *path, bool want_dir)
{
    size_t n = 0;
    while (path[n] != '\0' && n < VFS_PATH_MAX - 1)
        n++;

    char parent[VFS_PATH_MAX];
    char leaf[VFS_NAME_MAX + 1];
    split_path((const uint8_t *)path, (uint32_t)n, parent, leaf);

    int rc = 0;
    struct inode *dir = (parent[0] != '\0') ? path_walk_dir(root, parent, false, &rc) : root;
    if (dir == NULL)
        return;

    struct dentry *d = NULL;
    if (dir_remove_child_ex(dir, leaf, want_dir, &d) == BANIX_OK && d != NULL)
        vfs_dentry_detach(d);        /* 幂等: 未挂过 (parent==NULL) 时只放引用 */
}

/* 回滚: 反向删掉本次建出来的条目, 并清掉"本次隐式创建"的中间目录。 */
static void manifest_rollback(struct inode *root, struct ramfs_ent *ents, uint32_t processed)
{
    for (uint32_t k = processed; k > 0; k--) {
        struct ramfs_ent *e = &ents[k - 1];

        if (e->created) {
            char path[VFS_PATH_MAX];
            memcpy(path, e->name, e->namelen);
            path[e->namelen] = '\0';
            remove_path_quiet(root, path, e->type == RAMFS_ENTRY_DIR);
        }
        /* 隐式创建的中间目录: 只删本次之前不存在的那些 (pre_mask 之外的) */
        for (uint8_t kk = e->depth; kk >= 2; kk--) {
            if ((e->pre_mask & (1u << (kk - 2))) != 0)
                continue;
            char prefix[VFS_PATH_MAX];
            path_prefix(e->name, e->namelen, (uint8_t)(kk - 1), prefix);
            remove_path_quiet(root, prefix, true);
        }
    }
}

/* 第二遍: 真正建树; 失败回滚。 */
static int manifest_build(struct inode *root, struct ramfs_ent *ents, uint32_t count)
{
    uint32_t processed = 0;
    int rc = BANIX_OK;

    for (uint32_t i = 0; i < count; i++) {
        struct ramfs_ent *e = &ents[i];

        char parent[VFS_PATH_MAX];
        char leaf[VFS_NAME_MAX + 1];
        split_path(e->name, e->namelen, parent, leaf);

        int wrc = 0;
        struct inode *dir = (parent[0] != '\0')
                          ? path_walk_dir(root, parent, true, &wrc) : root;
        if (dir == NULL) {
            rc = (wrc != BANIX_OK) ? wrc : BANIX_ENOTDIR;
            break;
        }

        if (e->type == RAMFS_ENTRY_DIR) {
            struct ramfs_child *c = dir_find_child(dir, leaf);
            if (c != NULL) {
                struct inode *in = (c->dentry != NULL) ? c->dentry->inode : NULL;
                if (in == NULL || !BANIX_S_ISDIR(in->type)) {
                    rc = (in != NULL) ? BANIX_ENOTDIR : BANIX_EINVAL;
                    break;
                }
                /* 目录条目已存在 (隐式建过, 或镜像里重复列了): 幂等, 但 mode 以清单为准 */
                in->mode = e->mode & RAMFS_PERM_MASK;
                processed = i + 1;
                continue;
            }
            rc = dir_add(dir, leaf, VFS_DIR, e->mode & RAMFS_PERM_MASK, NULL, 0, NULL, NULL);
        } else {
            rc = dir_add(dir, leaf, VFS_REG, e->mode & RAMFS_PERM_MASK,
                         e->payload, e->size, NULL, NULL);
        }
        if (rc != BANIX_OK)
            break;

        e->created = true;
        processed = i + 1;
    }

    if (rc != BANIX_OK) {
        kprintf("ramfs: unpack failed (%d) after %lu entr%s; rolling back\n",
                rc, (unsigned long)processed, processed == 1 ? "y" : "ies");
        manifest_rollback(root, ents, processed);
        return rc;
    }
    return BANIX_OK;
}

int ramfs_unpack(const void *image, size_t size, struct inode *root)
{
    if (image == NULL || root == NULL)
        return BANIX_EINVAL;
    if (!BANIX_S_ISDIR(root->type) || priv_of(root) == NULL)
        return BANIX_ENOTDIR;

    const uint8_t *img = (const uint8_t *)image;
    if (size < RAMFS_HDR_LEN)
        return BANIX_EINVAL;
    if (memcmp(img, RAMFS_INITRAMFS_MAGIC, RAMFS_INITRAMFS_MAGIC_LEN) != 0)
        return BANIX_EINVAL;

    uint32_t count = rd_u32(img + 8);

    /* entry_count 与镜像长度自洽: 每条至少 21 字节 (20 头 + 1 名字)。 */
    if ((uint64_t)count > ((uint64_t)size - RAMFS_HDR_LEN) / (RAMFS_ENTRY_HDR_LEN + 1))
        return BANIX_EINVAL;
    if (count == 0)
        return (size == RAMFS_HDR_LEN) ? BANIX_OK : BANIX_EINVAL;

    struct ramfs_ent *ents = kmalloc((size_t)count * sizeof(*ents));
    if (ents == NULL)
        return BANIX_ENOMEM;

    int rc = manifest_validate(img, size, count, root, ents);
    if (rc == BANIX_OK)
        rc = manifest_build(root, ents, count);

    kfree(ents);
    return rc;
}
