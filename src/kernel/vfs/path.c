/*
 * Banix — VFS 路径解析 (阶段 5): vfs_lookup_at / 父子目录拆分 / cwd。
 *
 * ---------------------------- 解析规则 ----------------------------
 *   * 绝对路径 (以 '/' 开头) 从根出发, 忽略 cwd; 相对路径从 cwd 出发
 *     (cwd 为 NULL 时退化到根, 免得"还没 chdir 过"就完全不能用)。
 *   * "." 保持当前目录; ".." 回到父目录, **根的 ".." 仍是根**。
 *   * 连续的 '/' 折叠成一个; 末尾的 '/' 允许 (忽略)。
 *   * 路径长度 >= VFS_PATH_MAX -> ENAMETOOLONG (所以可用长度上限是 VFS_PATH_MAX-1)。
 *   * 中途某一段不是目录 -> ENOTDIR (含最后一段之后还有内容的情况)。
 *   * 层级 (处理的段数) 超过 VFS_PATH_DEPTH_MAX -> ELOOP。
 *   * 空路径 -> ENOENT。
 *
 * ---------------------------- 最小 dcache (vfs.h 冻结契约) ----------------------------
 * dentry 树本身就是 cache: 解析每一段时**先扫父->children 找同名**,
 *   - 命中 -> 直接复用那个 dentry, **不调用 fs 的 lookup**;
 *   - 未命中 -> 才调 fs 的 lookup, 并把返回的 dentry 挂到父目录下。
 * 因此"fs 每次 lookup 都新建 dentry"的实现也不会重复分配或泄漏: 同一个
 * (父, 名字) 在树里只会有一个 dentry —— dentry 同一性由 VFS 保证。
 *
 * 挂链由本文件负责 (vfs.h: fs 侧拿不到父 dentry, 它返回的 dentry parent 留 NULL)。
 *
 * 锁: 子树查找/挂链/引用增减都在 vfs.c 里持 g_vfs_lock 完成; 本文件**不持有**
 * VFS 锁去调 fs 的 lookup (fs 可能自己分配内存、加自己的锁)。
 */

#include <kernel/vfs.h>

#include <kernel/kstring.h>
#include <kernel/sched.h>

#include <stddef.h>

/* ------------------------------------------------------------------ */
/* 内部接口声明 (vfs.c / 其它 .c 提供; 见各文件的说明)                    */
/* ------------------------------------------------------------------ */

uint64_t vfs_lock(void);
void     vfs_unlock(uint64_t flags);

struct dentry *vfs_root_get(void);
struct dentry *vfs_dcache_lookup(struct dentry *parent, const char *name);
void           vfs_dentry_link(struct dentry *child, struct dentry *parent);

/* 本文件定义、供其它 .c 使用的内部符号 (自带原型, 也满足 -Wmissing-prototypes) */
bool vfs_name_ok(const char *name);
int  vfs_path_split(struct dentry *cwd, const char *path,
                    struct dentry **parent_out, char *name, size_t cap);

/* ------------------------------------------------------------------ */
/* 名字合法性                                                          */
/* ------------------------------------------------------------------ */

/*
 * 单个目录项名字的合法性: 非空、不超过 VFS_NAME_MAX、不含 '/'。
 * ('\0' 在 C 字符串里不可能出现在中间, 所以含 '\0' 的情况由"名字就是它本身"
 *  这一层天然排除。)
 * "." 与 ".." 是保留名, 不作为新建/删除的目标。
 */
bool vfs_name_ok(const char *name)
{
    if (name == NULL)
        return false;

    size_t n = strlen(name);
    if (n == 0 || n > VFS_NAME_MAX)
        return false;
    /* 内核 kstring.h 没有 strchr, 自己扫一遍: 名字里不允许出现 '/' */
    for (size_t i = 0; i < n; i++) {
        if (name[i] == '/')
            return false;
    }
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
        return false;

    return true;
}

/* ------------------------------------------------------------------ */
/* 路径解析                                                            */
/* ------------------------------------------------------------------ */

/* 取起点: 绝对路径 -> 根; 相对路径 -> cwd (没有 cwd 时退化到根) */
static struct dentry *path_base(struct dentry *cwd, bool absolute)
{
    if (!absolute && cwd != NULL) {
        vfs_dentry_get(cwd);
        return cwd;
    }
    return vfs_root_get();
}

int vfs_lookup_at(struct dentry *cwd, const char *path, struct dentry **out)
{
    if (path == NULL || out == NULL)
        return BANIX_EINVAL;

    size_t len = strlen(path);
    if (len >= VFS_PATH_MAX)
        return BANIX_ENAMETOOLONG;
    if (len == 0)
        return BANIX_ENOENT;

    bool absolute = (path[0] == '/');
    struct dentry *cur = path_base(cwd, absolute);
    if (cur == NULL)
        return BANIX_ENOENT;

    const char *p = path;
    uint32_t depth = 0;
    char comp[VFS_NAME_MAX + 1];

    while (*p != '\0') {
        /* 折叠连续的 '/' (顺带吃掉末尾的 '/') */
        while (*p == '/')
            p++;
        if (*p == '\0')
            break;

        size_t cl = 0;
        while (p[cl] != '\0' && p[cl] != '/') {
            if (cl >= VFS_NAME_MAX) {
                /* 单段就超过 VFS_NAME_MAX, 整条路径也不可能有效 */
                vfs_dentry_put(cur);
                return BANIX_ENAMETOOLONG;
            }
            comp[cl] = p[cl];
            cl++;
        }
        comp[cl] = '\0';
        p += cl;

        /* 层级计数: 每一段都算一步, 含 "." 与 ".." (防恶意长路径) */
        depth++;
        if (depth > VFS_PATH_DEPTH_MAX) {
            vfs_dentry_put(cur);
            return BANIX_ELOOP;
        }

        if (strcmp(comp, ".") == 0)
            continue;

        if (strcmp(comp, "..") == 0) {
            struct dentry *up = (cur->parent != NULL) ? cur->parent : cur;
            vfs_dentry_get(up);
            vfs_dentry_put(cur);
            cur = up;
            continue;
        }

        /* 要往里下一层, 当前必须是个目录 */
        if (!BANIX_S_ISDIR(cur->inode->type)) {
            vfs_dentry_put(cur);
            return BANIX_ENOTDIR;
        }

        /*
         * dcache 先查: 命中就直接复用, 不调 fs 的 lookup。
         * 这保证了同一个 (父, 名字) 在树里只有一个 dentry。
         */
        struct dentry *next = vfs_dcache_lookup(cur, comp);

        if (next == NULL) {
            /* 未命中: 交给文件系统解析 (它只造绑定, 不挂链) */
            if (cur->inode->iops == NULL || cur->inode->iops->lookup == NULL) {
                vfs_dentry_put(cur);
                return BANIX_ENOSYS;
            }

            int rc = cur->inode->iops->lookup(cur->inode, comp, &next);
            if (rc != BANIX_OK) {
                vfs_dentry_put(cur);
                return rc;              /* ENOENT 等原样透传 */
            }
            if (next == NULL) {
                vfs_dentry_put(cur);
                return BANIX_ENOENT;    /* 契约要求成功时必须给出 dentry */
            }

            /*
             * 挂链由 VFS 负责 (fs 侧 parent 留 NULL)。
             * 注意这里**不**改 nlink: 这个目录项在文件系统里本来就存在,
             * 只是第一次被 VFS 缓存下来; 计数不是"新链接"。
             */
            vfs_dentry_link(next, cur);
            vfs_dentry_get(next);       /* 调用方的引用 */
        }

        vfs_dentry_put(cur);
        cur = next;
    }

    *out = cur;
    return BANIX_OK;
}

/*
 * 把 path 拆成"父目录 dentry + 最后一段名字", 供 mkdir/unlink/rmdir 与
 * vfs_open 的 O_CREAT 使用。
 *
 * 成功时 *parent_out 已加引用 (调用方 vfs_dentry_put)。
 * 路径本身就是根 ("/" 或一串斜杠) 时没有名字可用 -> ENOENT。
 */
int vfs_path_split(struct dentry *cwd, const char *path,
                   struct dentry **parent_out, char *name, size_t cap)
{
    if (path == NULL || parent_out == NULL || name == NULL || cap == 0)
        return BANIX_EINVAL;

    size_t len = strlen(path);
    if (len >= VFS_PATH_MAX)
        return BANIX_ENAMETOOLONG;

    /* 复制一份, 掐掉末尾的 '/' (末尾 '/ ' 允许, 但要能取到最后一段名字) */
    char tmp[VFS_PATH_MAX];
    memcpy(tmp, path, len + 1);
    while (len > 0 && tmp[len - 1] == '/')
        tmp[--len] = '\0';
    if (len == 0)
        return BANIX_ENOENT;            /* 根: 没有可以创建/删除的名字 */

    /* 找最后一段的起点 */
    size_t slash = len;
    while (slash > 0 && tmp[slash - 1] != '/')
        slash--;

    const char *base = tmp + slash;
    if (!vfs_name_ok(base))
        return BANIX_EINVAL;
    if (strlen(base) >= cap)
        return BANIX_ENAMETOOLONG;
    memcpy(name, base, strlen(base) + 1);

    /* 父路径: 相对路径 (没有 '/' 前缀) 时用 cwd, 即 "." */
    char parent_path[VFS_PATH_MAX];
    if (slash == 0) {
        parent_path[0] = '.';
        parent_path[1] = '\0';
    } else {
        memcpy(parent_path, tmp, slash);
        parent_path[slash] = '\0';
    }

    struct dentry *parent = NULL;
    int rc = vfs_lookup_at(cwd, parent_path, &parent);
    if (rc != BANIX_OK)
        return rc;

    *parent_out = parent;
    return BANIX_OK;
}

/* ------------------------------------------------------------------ */
/* 当前工作目录                                                        */
/* ------------------------------------------------------------------ */

int vfs_chdir(const char *path)
{
    struct kthread *k = sched_current();
    if (k == NULL)
        return BANIX_ENOENT;

    struct dentry *d = NULL;
    int rc = vfs_lookup_at(k->cwd, path, &d);
    if (rc != BANIX_OK)
        return rc;

    if (!BANIX_S_ISDIR(d->inode->type)) {
        vfs_dentry_put(d);
        return BANIX_ENOTDIR;
    }

    struct dentry *old = k->cwd;
    k->cwd = d;                      /* lookup 给的那份引用转交给 cwd */
    vfs_dentry_put(old);
    return BANIX_OK;
}

/*
 * 把 cwd 的完整路径写进 buf (含结尾 NUL), 返回写入长度 (含 NUL)。
 * 缓冲不足 -> EINVAL (与 SYS_getcwd 的约定一致)。
 */
int vfs_getcwd(char *buf, size_t n)
{
    if (buf == NULL || n == 0)
        return BANIX_EINVAL;

    struct kthread *k = sched_current();
    if (k == NULL)
        return BANIX_ENOENT;

    /* cwd 没设过时以根为准 */
    struct dentry *d = k->cwd;
    if (d == NULL)
        d = vfs_root_get();
    else
        vfs_dentry_get(d);
    if (d == NULL)
        return BANIX_ENOENT;

    /*
     * 从 cwd 往根走, 把各段名字**从后往前**填进一个临时缓冲。
     * 根 (parent == NULL) 的名字是 "/", 单独处理: 根自身不贡献路径段。
     */
    char tmp[VFS_PATH_MAX];
    size_t pos = sizeof(tmp);
    tmp[--pos] = '\0';

    bool at_root = (d->parent == NULL);
    struct dentry *cur = d;

    while (!at_root && cur->parent != NULL) {
        size_t nl = strlen(cur->name);
        if (pos < nl + 1) {              /* +1 给前导 '/' */
            vfs_dentry_put(d);
            return BANIX_ENAMETOOLONG;
        }
        pos -= nl;
        memcpy(tmp + pos, cur->name, nl);
        tmp[--pos] = '/';
        cur = cur->parent;
    }

    if (pos == sizeof(tmp) - 1) {
        /* 一个字符都没写: 说明就是根 */
        tmp[pos = sizeof(tmp) - 2] = '/';
    }

    size_t out_len = strlen(tmp + pos) + 1;   /* 含 NUL */
    if (out_len > n) {
        vfs_dentry_put(d);
        return BANIX_EINVAL;
    }

    memcpy(buf, tmp + pos, out_len);
    vfs_dentry_put(d);
    return (int)out_len;
}
