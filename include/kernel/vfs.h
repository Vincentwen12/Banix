#ifndef BANIX_KERNEL_VFS_H
#define BANIX_KERNEL_VFS_H

#include <banix/error.h>
#include <banix/fcntl.h>
#include <banix/stat.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <kernel/spinlock.h>

/*
 * ============================ Banix VFS 核心 (阶段 5) ============================
 *
 * 设计目标: 一套够用的类 UNIX 抽象, 让 ramfs / tmpfs / ext2 / 管道 都能挂上来,
 * 而**系统调用层完全不需要知道底下是什么文件系统**。
 *
 * 四层对象 (自下而上):
 *   inode   一个"文件对象本身": 类型/权限/大小/时间戳/引用计数 + 操作表。
 *           生命周期: nlink 与 refcount **同时**为 0 才真正释放 (延迟删除)。
 *   dentry  一个"名字到 inode 的绑定"。目录就是一堆 dentry 构成的树。
 *           阶段 5 不做 dcache 回收: 目录树常驻 (ramfs/tmpfs 本来就在内存里)。
 *   file    一次"打开": 偏移 + 打开标志 + 引用计数 + 自己的操作表。
 *           file 可以覆盖 inode 的 fops —— 管道就靠这一点把同一个 inode 的
 *           读端与写端行为分开。
 *   mount   一次挂载: 挂载点 dentry + 文件系统名 + flags (只读等) + 根 inode。
 *
 * 每"进程"一份的 fd 表挂在 struct kthread 上 (sched.h 的 fds/cwd 两个字段),
 * 阶段 5 只有 init/shell 一个用户线程, 但接口**不能**写成全局单例 ——
 * 否则阶段 6 的 SYS_spawn 会串味。
 *
 * ---------------------------- 错误码约定 ----------------------------
 * 所有返回 int 的函数: 0 = 成功 (BANIX_OK), 负数 = 错误 (见 banix/error.h)。
 * **注意宏本身就是负数**, 所以是 `return BANIX_ENOENT;`, 比较也用宏本身,
 * 不要写 `-BANIX_ENOENT` (那等于 +2, 断言会永远失败)。
 * 路径/名字相关的错误: ENOENT(不存在) / EEXIST(已存在) / ENOTDIR(中途不是目录)
 * EISDIR(该操作不适用于目录) / ENOTEMPTY(rmdir 非空) / ENAMETOOLONG / EINVAL
 * (名字含 '/' 或 '\0') / ELOOP(层级过深) / EROFS(只读挂载) / EMFILE(fd 耗尽)。
 * ==============================================================================
 */

#define VFS_NAME_MAX   255
#define VFS_PATH_MAX   256
#define VFS_FD_MAX     32
#define VFS_MOUNT_MAX  8

/* 路径解析的最大层级(含中间目录)。超出 -> BANIX_ELOOP。
 * 阶段 5 不实现符号链接, 这个上限同时兜住恶意长路径与将来的链接成环。 */
#define VFS_PATH_DEPTH_MAX 32

enum vfs_type {
    VFS_NONE = 0,
    VFS_REG,      /* 普通文件 */
    VFS_DIR,      /* 目录 */
    VFS_CHR,      /* 字符设备 (控制台) */
    VFS_PIPE      /* 管道 */
};

/* 文件类型的 vfs_type <-> BANIX_S_IF* 互转由 vfs.c 内部完成, 外部只用 S_IF* */

struct inode;
struct dentry;
struct file;
struct mount;
struct vfs_dirent;
struct vspace;

/* ------------------------------------------------------------------ 操作表 */

/*
 * inode 操作 (元数据/目录操作)。任何一项为 NULL = 该文件系统不支持该操作,
 * VFS 会直接返回 BANIX_ENOSYS, 不会去调用 NULL。
 *
 * 【dentry 父子链归属 —— 冻结契约】`lookup` 只拿得到父 **inode**, 拿不到父 dentry,
 * 所以**文件系统不需要、也无法自己把新 dentry 挂进树**:
 *   - fs 侧只需 `vfs_dentry_alloc(name, child_inode, NULL)` 造一个绑定到子 inode 的
 *     dentry(或直接返回它自己缓存的那一个), **parent 可以留 NULL**;
 *   - **挂链由 VFS/path.c 负责**: 拿到返回的 dentry 后设置 `child->parent = 父dentry`
 *     并把它串进 `父->children`。
 * 这样文件系统侧完全不必了解 dentry 树的结构, 树的一致性只有一个地方维护。
 *
 * 【最小 dcache】dentry 树本身就是 cache: path.c 每次解析**先扫 `父->children` 找同名**,
 * 命中就直接复用(不调用 fs 的 lookup), 未命中才调 fs 的 lookup 并把结果挂上去。
 * 因此"每次 lookup 都新建 dentry"的实现也不会重复分配或泄漏, 同一个 (父,名字)
 * 在树里始终只有**一个** dentry —— 这对 `..` 回退与将来"按 dentry 打开"很重要。
 * 文件系统**不要求**保持 dentry 同一性, 那由 VFS 保证。
 */
struct inode_ops {
    int (*lookup)(struct inode *dir, const char *name, struct dentry **out);
    int (*create)(struct inode *dir, const char *name, uint32_t mode,
                  struct dentry **out);
    int (*unlink)(struct inode *dir, const char *name);
    int (*mkdir) (struct inode *dir, const char *name, uint32_t mode);
    int (*rmdir) (struct inode *dir, const char *name);

    /*
     * 最终释放钩子 (阶段 5 追加): 当 inode 的 nlink==0 且 refcount==0 时,
     * **VFS 在释放 inode 本身之前**调用它, 让文件系统归还自己的私有资源
     * (ramfs: 数据缓冲/数据页 + priv; ext2: 只读镜像无需释放, 可留 NULL 或空实现)。
     *
     * 为什么放在操作表里而不是一个全局 hook: 挂载点可能来自**不同文件系统**,
     * 一个全局函数无法判断某个 inode 属于谁 —— 那样第二个文件系统一挂上就错。
     * 为 NULL 表示该 fs 没有需要归还的东西。
     * 返回值忽略 (释放路径不应失败); 但**必须**释放干净, 不可半途返回。
     */
    int (*evict)(struct inode *in);

    /* 按**条目序号**取一条目录项 (0 = 第一条)。用于 readdir 与 SYS_read(dir)。
     * 序号超出 -> BANIX_ENOENT (调用方据此判定目录结束)。 */
    int (*readdir)(struct inode *dir, uint64_t index, struct vfs_dirent *out);
};

/*
 * file 操作 (数据)。
 *
 * 【offset 归属 —— 冻结契约】`file->offset` 由 **fops 自己读取并推进**,
 * VFS 绝不碰它。理由: vfs.c 不许按 inode 类型特判(见下面 readdir 的说明),
 * 而"目录读一次 offset++"这种规则只有 fops 自己知道; 由 VFS 再补一次就会出现
 * "读一次跳两块"或"永远读同一块"这类难查的错位。
 *    - read : 从 f->offset 读, 读到多少就把 f->offset 加多少; 返回字节数, 0 = EOF;
 *             目录则用 f->offset 当条目序号, 填一条 banix_dirent, f->offset++, 返回
 *             该结构的大小; 序号越界返回 0。
 *    - write: 同理, 写多少加多少。**O_APPEND 也由 fops 自己判断**
 *             (`f->flags & BANIX_O_APPEND` 时写到末尾) —— 它看得到 f->flags。
 *    - seek : 自己改写 f->offset 并返回新偏移; 不支持定位的对象返回 BANIX_ESPIPE。
 *    - open/close: 只管资源, 不负责 offset。
 */
struct file_ops {
    int  (*open) (struct inode *in, struct file *f);
    long (*read) (struct file *f, void *buf, size_t n);      /* 返回字节数或负错误码 */
    long (*write)(struct file *f, const void *buf, size_t n);/* 返回字节数或负错误码 */
    int  (*close)(struct inode *in, struct file *f);
    long (*seek) (struct file *f, long off, int whence);
    int  (*ioctl)(struct file *f, unsigned cmd, void *arg);

    /*
     * 阶段 7 追加: **fd 表复制**时给新副本补一份"按 file 对象计"的资源。
     *
     * 为什么需要它: `vfs_fdtable_clone`/`dup_stdio` 是**深拷贝** (契约要求
     * file->refcount++ 与 inode->refcount++), 于是同一个底层对象会对应**多个**
     * `struct file`。若某个对象的生命周期/端计数是**按 file 对象**记的, 那么
     * 每个副本各自 close 一次就会把它多减 —— 管道就是这个 bug 的第一个受害者
     * (`refs`/`readers`/`writers` 按"端"计数, 却按"file 对象"递减 ⇒ 提前归零 ⇒
     * 在已释放的 pipe 上取锁, 表现为单核 IF=0 永久自旋)。
     *
     * 契约:
     *   - 在**副本已经造好、且已经通过所有可能失败的步骤之后**、安装进目标 fd 表
     *     **之前**调用; 因此它**不允许失败** (void), 调用方也**不需要**为它做回滚 ——
     *     这一点是刻意的: 见 fd.c 里 `fdtable_copy_range` 的两段式顺序说明。
     *   - 实现方必须自己取锁, 并只碰"与这个 file 对象绑定的"计数/资源。
     *   - 与之对称的释放路径是既有的 `close` (副本被关时走它) —— 所以钩子里加了
     *     什么, 必须在 `close` 里减什么。**两边必须成对**, 这是本钩子唯一的纪律。
     *   - NULL = 该对象没有"按 file 对象计"的资源 (普通文件/目录/控制台) ⇒ 无操作,
     *     既有文件系统**零改动**。
     */
    void (*clone_ref)(struct file *src, struct file *dst);
};

/* VFS 内部的目录项表示 (fs 实现填; 与用户态 ABI 的 banix_dirent 是两回事) */
struct vfs_dirent {
    uint64_t ino;
    uint32_t type;                  /* BANIX_S_IF* */
    char     name[VFS_NAME_MAX + 1];
};

/* ------------------------------------------------------------------ 对象 */

struct inode {
    uint64_t ino;
    uint32_t type;                  /* **类型** (BANIX_S_IF* 之一) */
    uint32_t mode;                  /* **只有权限位**, 不含类型: 低 12 位 (rwxrwxrwx + setuid/setgid/sticky)。
                                     * 类型位在 type 里, 不要重复塞进 mode —— 两者合起来才是
                                     * 用户态看到的 st_mode: `st_mode = type | (mode & 0x0FFF)`。
                                     * (文件系统的 i_mode 是**含类型位**的, 转进来时要拆开。) */
    uint32_t uid, gid;
    uint64_t size;                  /* 字节数 */
    uint64_t atime, mtime, ctime;   /* 秒 */
    int      refcount;              /* 被 file/dentry 引用的次数 */
    int      nlink;                 /* 目录项链接数; unlink 递减 */
    bool     zombie;                /* nlink==0 但 refcount>0: 等待最后释放 */
    const struct inode_ops *iops;
    const struct file_ops  *fops;
    struct mount *sb;               /* 所属挂载 */
    void    *priv;                  /* 各 fs 私有 (ramfs: 数据块链; ext2: 只读镜像指针) */
};

struct dentry {
    char name[VFS_NAME_MAX + 1];
    struct inode  *inode;           /* 绑定到的 inode (阶段 5 恒非 NULL) */
    struct dentry *parent;          /* 父目录 (根为 NULL) */
    struct dentry *children;        /* 子链 (单链表, 顺序即创建顺序) */
    struct dentry *sibling;         /* 同父兄弟链 */
    int refcount;
};

struct file {
    uint32_t fd;                    /* 在 fd 表里的下标 (诊断用) */
    uint64_t offset;                /* 当前读写偏移; 目录时是条目序号 */
    uint32_t flags;                 /* BANIX_O_* */
    int      refcount;
    struct inode *inode;
    /* 优先于 inode->fops: 管道用它在**同一 inode** 上区分读端/写端 */
    const struct file_ops *fops;
    void *priv;                     /* pipe: 指向 struct pipe + 方向 */
};

struct mount {
    struct dentry *root;            /* 挂载点 dentry (文件系统根) */
    struct inode  *root_inode;
    const char    *fs_name;         /* "ramfs" / "tmpfs" / "ext2" */
    uint64_t       flags;           /* MS_RDONLY 等 */
    struct mount  *next;
};

#define VFS_MS_RDONLY 0x0001u

/* fd 表: 每"进程"一份。fd_flags 承载 FD_CLOEXEC 之类 (阶段 5 只记录)。 */
struct fdtable {
    struct file *files[VFS_FD_MAX];
    uint32_t     fd_flags[VFS_FD_MAX];
};

/* ------------------------------------------------------------------ 生命周期 */

/* 建立 rootfs (由 kmain 在 kheap 之后调用)。 */
void vfs_init(void);

/*
 * 挂载。path 是挂载点 ("/" 表示把它变成根)。root_inode 由文件系统创建。
 * 返回 0 / 负错误码 (ENOENT 挂载点不存在 / EBUSY 已挂过 / ENOSPC 表满)。
 */
int vfs_mount(const char *path, struct inode *root_inode, const char *fs_name,
              uint64_t flags);

/* ------------------------------------------------------------------ 路径解析 */

/*
 * 从 cwd 出发解析 path (绝对路径忽略 cwd)。成功时 *out 拿到 dentry 且**已加引用**,
 * 调用方用完要 vfs_dentry_put()。
 * 处理: "/" 开头(绝对) / "." / ".." ("/" 的 .. 仍是 "/") / "//" 折叠 / 末尾 "/" 允许。
 * 拒绝: 名字含 '\0'; 路径 >= VFS_PATH_MAX -> ENAMETOOLONG;
 *       途中的中间段不是目录 -> ENOTDIR; 层级 > VFS_PATH_DEPTH_MAX -> ELOOP。
 */
int vfs_lookup_at(struct dentry *cwd, const char *path, struct dentry **out);

/* 以上两种 dentry 引用计数管理 (dentry 常驻, 这里只用于将来做回收时对账) */
void vfs_dentry_get(struct dentry *d);
void vfs_dentry_put(struct dentry *d);

/* ------------------------------------------------------------------ fd 层 */

/*
 * fd 表管理。
 *   create   : 新建一张空表 (无任何 fd)。
 *   init_stdio: 把 0/1/2 接到控制台字符设备 (init/shell 起来时由内核调用)。
 *   dup_stdio: 把 src 的 0/1/2 **复制**到 dst —— **必须 file->refcount++ 与
 *              inode->refcount++**, 否则父进程关 fd 时会误释放子进程还在用的对象。
 *              其余槽位一律 NULL, fd_flags 一律 0。
 *   clone    : (阶段 7, fork 用) 复制 src 的**全部** fd 到 dst, 语义与 dup_stdio 相同
 *              (每项 file/inode refcount 各 +1, fd_flags 按值拷贝), 只是范围不是
 *              只有 0/1/2。**这是 fork 与 spawn 的关键区别**:
 *                spawn 只继承 0/1/2 (dup_stdio, POSIX 意义上更像"新会话程序");
 *                fork 继承全部 (POSIX 要求), 于是 shell 的 `|` 能靠 fork 后 dup2 搭起来。
 *              失败时必须把**已经复制成功的那些项**回滚 (refcount 减回去), 否则
 *              一次失败的 fork 会永久抬高一堆引用计数 —— 那是查不出来的泄漏。
 *   close_cloexec: SYS_exec 用: 关闭所有带 FD_CLOEXEC 的 fd。
 *   destroy  : 关闭所有 fd (每项走一次 vfs_close), 再释放表本身。
 *              调用者保证之后不再使用该表。
 */
int  vfs_fdtable_create(struct fdtable **out);
int  vfs_fdtable_init_stdio(struct fdtable *t);
int  vfs_fdtable_dup_stdio(const struct fdtable *src, struct fdtable *dst);
int  vfs_fdtable_clone(const struct fdtable *src, struct fdtable *dst);
int  vfs_fdtable_close_cloexec(struct fdtable *t);
void vfs_fdtable_destroy(struct fdtable *t);

/* 当前线程的 fd 表与 cwd (取不到时返回 NULL / 失败) */
struct fdtable *vfs_current_fds(void);
struct dentry  *vfs_current_cwd(void);

/* fd 层系统调用实现 (SYS_* 直接转调这些) */
int  vfs_open(const char *path, uint32_t flags, uint32_t mode, int *out_fd);
long vfs_read(int fd, void *buf, size_t n);            /* 目录 fd: 返回一条 banix_dirent 的大小 */
long vfs_write(int fd, const void *buf, size_t n);
int  vfs_close(int fd);
long vfs_lseek(int fd, long off, int whence);
int  vfs_fcntl(int fd, int cmd, long arg);

/*
 * select/pselect6 的最小支撑 (说明见 vfs/fd.c 里紧跟 console_rx_cond() 的那段):
 *   vfs_console_readable()      —— 纯判定: tty(fd0) 是否有一整行待读 (无副作用)
 *   vfs_console_rx_wait_slice() —— 让出 CPU 一小段, 醒来重判
 * 刻意分成两个而不是做成一个阻塞函数: 本文件的 console_rx_cond() 恒为假
 * (约定: cond 必须无副作用, 不能调会吃掉字节的 getchar), 所以阻塞只能是
 * "睡一小段再重判" —— 与 console_dev_read() 完全同一条路径, 不新造唤醒机制。
 * 【已知边界】判定口径是**整行队列**, 所以原始模式程序 (vim) 需要再接原始环
 * 判空; 当前没接, 因为它不在当前目标里 —— 要接就接在 vfs/fd.c 的那句话上。
 */
int  vfs_console_readable(void);
void vfs_console_rx_wait_slice(uint64_t ticks);

/*
 * 把一个**已经建好的** struct file 装进当前线程的 fd 表, 返回分配到的 fd。
 *
 * **供 SYS_pipe 使用** —— 管道一次要装两端, 而 open() 是从路径建 file, 不适用。
 * 约定:
 *   - 先一次性数够空闲槽位; 不足直接返回 BANIX_EMFILE 且**零副作用**(不分配 file);
 *   - 成功时把 file 的引用交给 fd 表(调用方不要再自己 put)并写 *out_fd;
 *   - 失败时 *out_fd 不变。
 * fd_flags 见 banix/fcntl.h 的 BANIX_FD_*。
 */
int  vfs_fd_install(struct file *f, uint32_t fd_flags, int *out_fd);

/*
 * 复制 fd (SYS_dup / SYS_dup2 的 VFS 侧)。两者共享同一个 struct file:
 * **file->refcount++**, 于是 close 掉一个不会让另一个失效; 偏移也是共享的
 * (这是 UNIX 的语义, 不是缺陷)。
 *
 *   vfs_dup(oldfd, &newfd): 分配**当前最小的空闲** fd 号。
 *   vfs_dup2(oldfd, newfd): 把 oldfd 复制到指定的 newfd 上;
 *                           newfd 若已打开则**先关掉它**; oldfd == newfd 时
 *                           什么都不做直接成功 (UNIX 语义, 不能自己关掉自己)。
 *
 * 返回 0 / 负错误码 (EBADF oldfd 非法或空槽; EMFILE 无空闲槽; EINVAL newfd 越界)。
 * 失败时目标槽位**保持原样**。
 */
int  vfs_dup(int oldfd, int *out_newfd);
int  vfs_dup2(int oldfd, int newfd);

int  vfs_stat_path(const char *path, struct banix_stat *out);
int  vfs_stat_fd(int fd, struct banix_stat *out);
int  vfs_unlink(const char *path);
int  vfs_mkdir(const char *path, uint32_t mode);
int  vfs_rmdir(const char *path);
int  vfs_chdir(const char *path);
int  vfs_getcwd(char *buf, size_t n);

/* ------------------------------------------------------------------ 工具 */

/*
 * 延迟删除收尾: 遍历 inode 表, 把 nlink==0 && refcount==0 的 inode 真正释放
 * (调用文件系统的销毁路径)。
 * 由 **回收路径** 在关掉 fd 表之后调用 —— 见 kernel/reap.h 的顺序要求。
 * 不取调度器锁; 内部用 VFS 自己的锁。
 */
void vfs_reap(void);

/* 一个空的 inode_ops / file_ops, 便于文件系统只填需要的那几项 */
extern const struct inode_ops vfs_empty_inode_ops;

/*
 * 引用计数契约 (冻结; 所有 fs 都按这一条, 不要各自发明)
 *
 *   refcount = "有多少个引用者" = 命名它的 dentry 数 + 打开它的 file 数。
 *   nlink    = 目录项链接数 (名字数)。
 *   **两者同时为 0 才释放**: nlink 先到 0 只是置 zombie(名字没了但仍被打开),
 *   最后一个引用者放手时才调 iops->evict() 并释放 inode。
 *
 *   vfs_inode_alloc() 返回一个全新 inode: refcount = 1 (调用者持有的那一份),
 *                     nlink = 0, zombie = false。**调用者随后必须自己设 nlink。**
 *   vfs_dentry_alloc() **对它绑定的 inode 取一次引用 (refcount++)** ——
 *                     "每个 dentry 各持一份"是通用且正确的规则, 硬链接也成立。
 *   于是"新建文件"的标准序列是:
 *       in = vfs_inode_alloc(...);  in->nlink = 1;
 *       d  = vfs_dentry_alloc(name, in, NULL);
 *       vfs_inode_put(in);          -- 放掉 alloc 给的那份, 此后由 dentry 持有
 *   file 打开时由 vfs_open 做 vfs_inode_get(), close 时 vfs_inode_put()。
 *   vfs_inode_put() 在 refcount 归 0 且 nlink==0 时负责 evict + 释放。
 */
struct inode  *vfs_inode_alloc(enum vfs_type type, uint32_t mode,
                               const struct inode_ops *iops,
                               const struct file_ops *fops);
void           vfs_inode_put(struct inode *in);
void           vfs_inode_get(struct inode *in);

/*
 * dentry 分配。**挂链由 VFS 负责**(见上面 inode_ops 的说明): 这里只造对象,
 * parent 可以传 NULL, VFS 在把它挂进树时会设置 parent 并串进 children。
 *
 * 【谁摘链 —— 冻结】**VFS 摘, 文件系统不摘**。
 *   - 文件系统的 unlink/rmdir 只做"删掉自己目录里的那一项 + 递减 nlink",
 *     **不要**调用 vfs_dentry_detach(), 否则 VFS 再摘一次会双重释放;
 *   - VFS 在 iops->unlink/rmdir 返回 0 之后, 自己把对应的子 dentry 从父的
 *     children 链上摘掉并放引用。
 * 理由与 lookup 一致: dentry 树的一致性只在 VFS 一处维护。
 */
struct dentry *vfs_dentry_alloc(const char *name, struct inode *in,
                                struct dentry *parent);
/* 把 child 从 parent 的子链上摘掉 (内部用; 仅 VFS 调用) */
void           vfs_dentry_detach(struct dentry *child);

#endif /* BANIX_KERNEL_VFS_H */
