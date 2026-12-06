/*
 * Banix — Linux ABI / L1b 文件与目录类号位 (ld.so 必需的最小集)
 *
 *   open(2) · openat(257) · close(3) · lseek(8) · fstat(5) · stat(4)
 *   newfstatat(262) · access(21) · readlink(89)
 *
 * 只复用既有 vfs_* / fd 表 / copy_*_user; 失败一律负 Linux errno; 绝不 panic。
 * 接口与常量见 include/kernel/linux_fs.h。
 */

#include <kernel/linux_fs.h>

#include <kernel/syscall_k.h>      /* copy_str_from_user / copy_to_user */
#include <kernel/vfs.h>            /* vfs_open / vfs_close / vfs_lseek / vfs_stat_* */

#include <banix/error.h>           /* Banix errno 宏 (负值) */
#include <banix/fcntl.h>           /* BANIX_O_* / BANIX_SEEK_* */
#include <banix/linux.h>           /* LINUX_EFAULT / LINUX_EINVAL / LINUX_ENOSYS */
#include <banix/stat.h>            /* struct banix_stat / BANIX_S_IF* */

#include <stddef.h>
#include <stdint.h>

/* ------------------------------------------------------------------ */

#define LINUX_PATH_MAX 256u        /* = VFS_PATH_MAX */

/*
 * Banix errno -> Linux errno。
 *
 * **不能混用**: Banix EFAULT 是 -8 而 Linux 是 14; ENOSYS -10 vs 38; EINVAL -5 vs 22。
 * 所以这里用**符号名**配对 (不写死数字), 免得两边哪天调整了数值就静默错位。
 * 未列出的错误码统一映射到 EINVAL —— 与 arch-cpu 在 linux_syscall.c 里的兜底口径一致。
 */
long linux_fs_errno(int banix_rc)
{
    switch (banix_rc) {
    case BANIX_OK:          return 0;
    case BANIX_ENOENT:      return -(long)2;    /* ENOENT */
    case BANIX_EBADF:       return -(long)9;    /* EBADF */
    case BANIX_EAGAIN:      return -(long)11;   /* EAGAIN */
    case BANIX_EFAULT:      return -(long)LINUX_EFAULT;
    case BANIX_EACCES:      return -(long)13;   /* EACCES */
    case BANIX_EBUSY:       return -(long)16;   /* EBUSY */
    case BANIX_EEXIST:      return -(long)17;   /* EEXIST */
    case BANIX_ENOTDIR:     return -(long)20;   /* ENOTDIR */
    case BANIX_EISDIR:      return -(long)21;   /* EISDIR */
    case BANIX_EINVAL:      return -(long)LINUX_EINVAL;
    case BANIX_EMFILE:      return -(long)24;   /* EMFILE */
    case BANIX_ENOTTY:      return -(long)25;   /* ENOTTY */
    case BANIX_ENOSPC:      return -(long)28;   /* ENOSPC */
    case BANIX_ESPIPE:      return -(long)29;   /* ESPIPE */
    case BANIX_EROFS:       return -(long)30;   /* EROFS */
    case BANIX_EPIPE:       return -(long)32;   /* EPIPE */
    /* Banix 没有 ERANGE (也没有 getcwd 的 ERANGE 语义) ⇒ 不在此映射 */
    case BANIX_ENAMETOOLONG:return -(long)36;   /* ENAMETOOLONG */
    case BANIX_ENOSYS:      return -(long)LINUX_ENOSYS;
    /*
     * 【2026-10-07 真机缺陷记录: 缺映射 ⇒ 真话被 default 吞成 EINVAL】
     *
     * 上面这张表漏了 wait 家族的两个码, 于是它们都落进 `default:` 变成 **EINVAL**。
     * 真机症状 (LINUX_SYSCALL_TRACE):
     *     [nr] 61 a0=0x4 a1=0x62a270 a2=0x0 a3=0x0    <- wait4(4, &st, 0, NULL)
     *     linux: nr=61 -> ret=-22 (EINVAL)
     *     gcc: fatal error: failed to get exit status: Invalid argument
     * gcc 看到 "Invalid argument" 就 fatal; 而真相是 **waitpid 说"这不是我的孩子"**。
     * 这与本会话早先 getcwd 那次是**同一个病**: 一个没被映射的码伪装成 EINVAL,
     * 把真正的病因藏起来, 让排查方向完全跑偏。
     * ⇒ 宁可让 default 变得刺眼(见下), 也不要继续用 EINVAL 当"不知道"。
     */
    case BANIX_ECHILD:      return -(long)10;   /* ECHILD: 没有这个子进程 */
    case BANIX_ETIMEDOUT:   return -(long)110;  /* ETIMEDOUT */
    /*
     * default: 明确用 **EIO** 而不是 EINVAL —— EINVAL 会让调用方以为是"参数非法"
     * (这正是 gcc 上当的地方), 而 EIO 至少逼着人来看内核日志。改这一行是刻意的:
     * 本表漏映射过一次的代价, 比"默认值不够好看"大得多。
     */
    default:                return -(long)5;    /* EIO: 未映射的 Banix 码 (见上) */
    }
}

/* ------------------------------------------------------------------ */
/* 两处显式转换                                                        */
/* ------------------------------------------------------------------ */

/* Linux O_* -> Banix BANIX_O_* —— 逐位对照, 不靠数值巧合 (NONBLOCK 两家就不同) */
static uint32_t o_to_banix(uint64_t lflags)
{
    uint32_t b = 0;

    switch (lflags & LINUX_O_ACCMODE) {
    case LINUX_O_WRONLY: b |= BANIX_O_WRONLY; break;
    case LINUX_O_RDWR:   b |= BANIX_O_RDWR;   break;
    default:             b |= BANIX_O_RDONLY; break;
    }

    if (lflags & LINUX_O_CREAT)     b |= BANIX_O_CREAT;
    if (lflags & LINUX_O_EXCL)      b |= BANIX_O_EXCL;
    if (lflags & LINUX_O_TRUNC)     b |= BANIX_O_TRUNC;
    if (lflags & LINUX_O_APPEND)    b |= BANIX_O_APPEND;
    if (lflags & LINUX_O_NONBLOCK)  b |= BANIX_O_NONBLOCK;
    if (lflags & LINUX_O_DIRECTORY) b |= BANIX_O_DIRECTORY;
    if (lflags & LINUX_O_CLOEXEC)   b |= BANIX_O_CLOEXEC;
    /* O_NOFOLLOW / O_NOCTTY 等 Banix 无对应位: 明确忽略 (不回 EINVAL), 因为它们是
       "可选行为提示", 拒绝会让只看这些标志的程序打不开文件。 */

    return b;
}

/* Banix 类型位 -> Linux 类型位 (显式 switch; 今天数值恰好相同, 但**不依赖**这件事) */
static uint32_t type_to_linux(uint32_t banix_mode)
{
    switch (banix_mode & BANIX_S_IFMT) {
    case BANIX_S_IFREG:  return LINUX_S_IFREG;
    case BANIX_S_IFDIR:  return LINUX_S_IFDIR;
    case BANIX_S_IFCHR:  return LINUX_S_IFCHR;
    case BANIX_S_IFPIPE: return LINUX_S_IFIFO;
    default:             return 0u;             /* 未知类型: 只留权限位 */
    }
}

/*
 * Banix stat -> Linux 144B stat。**逐字段填**, 绝不 memcpy。
 * 时间戳: Banix 只有秒 (无纳秒), 所以 nsec 一律 0；st_blocks 按 512B*4K 页折算。
 */
static void fill_linux_stat(const struct banix_stat *bs, struct linux_stat *ls)
{
    ls->st_dev   = 1u;                          /* 单一"设备": 与 Linux 程序无关紧要 */
    ls->st_ino   = bs->st_ino;
    ls->st_nlink = 1u;                          /* Banix 的 banix_stat 不暴露 nlink */
    ls->st_mode  = type_to_linux(bs->st_mode) | (bs->st_mode & 0xFFFu);
    ls->st_uid   = bs->st_uid;
    ls->st_gid   = bs->st_gid;
    ls->__pad0   = 0u;
    ls->st_rdev  = 0u;
    ls->st_size  = (int64_t)bs->st_size;
    ls->st_blksize = 4096;
    ls->st_blocks  = (int64_t)((bs->st_size + 511u) / 512u);
    ls->st_atime = (int64_t)bs->st_atime;
    ls->st_atime_nsec = 0u;
    ls->st_mtime = (int64_t)bs->st_mtime;
    ls->st_mtime_nsec = 0u;
    ls->st_ctime = (int64_t)bs->st_ctime;
    ls->st_ctime_nsec = 0u;
    ls->__unused[0] = 0;
    ls->__unused[1] = 0;
    ls->__unused[2] = 0;
}

/* 路径 -> 内核缓冲 (经 copy_str_from_user; 任何问题 -> 负 Linux errno) */
static long read_path(uint64_t uptr, char *dst, size_t cap)
{
    if (uptr == 0u)
        return -(long)LINUX_EFAULT;

    int rc = copy_str_from_user(dst, (const char *)(uintptr_t)uptr, cap);
    if (rc != BANIX_OK)
        return linux_fs_errno(rc);

    return 0;
}

/* ------------------------------------------------------------------ */
/* 号位实现                                                            */
/* ------------------------------------------------------------------ */

/*
 * openat(257)。Banix 没有 *at() 语义 ⇒ 只支持 `dirfd == AT_FDCWD` (等价于 open,
 * 因为 vfs_open 本来就相对 cwd 解析); 其它 dirfd -> -ENOSYS。
 * 为什么这是可接受的: ld.so/glibc 打开库时用的正是 AT_FDCWD。
 */
long linux_openat(uint64_t dirfd, uint64_t path, uint64_t flags, uint64_t mode)
{
    /*
     * ⚠️ 必须按 **32 位有符号** 解释 dirfd。AT_FDCWD 是 -100, 而 x86-64 调用约定下
     * 一个 int 实参只保证**低 32 位**有意义 (调用方常用 `mov $0xffffff9c,%edi`, 高 32 位被清零)。
     * 真机实测 ld.so 传进来的是 0x00000000FFFFFF9C = 4294967196; 按 (int64_t) 比较时
     * 它 != -100 ⇒ 被误判成"真 dirfd" ⇒ 返回 -ENOSYS ⇒ ld.so 报
     * "libc.so.6: cannot open shared object file: Error 38" ⇒ 动态链接全线失败。
     */
    if ((int32_t)dirfd != (int32_t)LINUX_AT_FDCWD)
        return -(long)LINUX_ENOSYS;             /* 真正的 *at(dirfd) 未实现 */

    char kp[LINUX_PATH_MAX];
    long rc = read_path(path, kp, sizeof kp);
    if (rc != 0)
        return rc;

    int fd = -1;
    int vrc = vfs_open(kp, o_to_banix(flags), (uint32_t)mode, &fd);
    if (vrc != BANIX_OK)
        return linux_fs_errno(vrc);

    return (long)fd;
}

long linux_open(uint64_t path, uint64_t flags, uint64_t mode)
{
    return linux_openat((uint64_t)(int64_t)LINUX_AT_FDCWD, path, flags, mode);
}

long linux_close(uint64_t fd)
{
    int rc = vfs_close((int)fd);
    return (rc == BANIX_OK) ? 0 : linux_fs_errno(rc);
}

/* whence: Linux SEEK_SET/CUR/END == 0/1/2 == Banix 的对应值 (逐项核对过) */
long linux_lseek(uint64_t fd, uint64_t off, uint64_t whence)
{
    if (whence > 2u)
        return -(long)LINUX_EINVAL;

    long rc = vfs_lseek((int)fd, (long)(int64_t)off, (int)whence);
    if (rc < 0)
        return linux_fs_errno((int)rc);

    return rc;                                  /* 成功: 新偏移 */
}

long linux_fstat(uint64_t fd, uint64_t stbuf)
{
    if (stbuf == 0u)
        return -(long)LINUX_EFAULT;

    struct banix_stat bs;
    int rc = vfs_stat_fd((int)fd, &bs);
    if (rc != BANIX_OK)
        return linux_fs_errno(rc);

    struct linux_stat ls;
    fill_linux_stat(&bs, &ls);

    if (copy_to_user((void *)(uintptr_t)stbuf, &ls, sizeof ls) != BANIX_OK)
        return -(long)LINUX_EFAULT;

    return 0;
}

long linux_stat(uint64_t path, uint64_t stbuf)
{
    if (stbuf == 0u)
        return -(long)LINUX_EFAULT;

    char kp[LINUX_PATH_MAX];
    long rc = read_path(path, kp, sizeof kp);
    if (rc != 0)
        return rc;

    struct banix_stat bs;
    int vrc = vfs_stat_path(kp, &bs);
    if (vrc != BANIX_OK)
        return linux_fs_errno(vrc);

    struct linux_stat ls;
    fill_linux_stat(&bs, &ls);

    if (copy_to_user((void *)(uintptr_t)stbuf, &ls, sizeof ls) != BANIX_OK)
        return -(long)LINUX_EFAULT;

    return 0;
}

/* 同 openat: 只支持 AT_FDCWD, 外加 AT_EMPTY_PATH 的 fstat 等价形式 */
long linux_newfstatat(uint64_t dirfd, uint64_t path, uint64_t stbuf, uint64_t flags)
{
    /*
     * AT_EMPTY_PATH (0x1000): 用 dirfd 本身查它的 stat ⇒ **等价 fstat(fd)**。
     * 真机实测 glibc/ld.so 就是这么做的: trace 里 `newfstatat dirfd=3` —— 它刚 openat
     * 到 libc.so.6, 立刻用 fd 查它的属性。原先把"非 AT_FDCWD"一律回 -ENOSYS, 于是
     * ld.so 拿不到共享库的 stat ⇒ 动态链接失败。
     * 这条只**返回**属性、无副作用, 所以直接转发给 linux_fstat 是安全的。
     */
    if (((uint32_t)flags & LINUX_AT_EMPTY_PATH) != 0u &&
        (int32_t)dirfd != (int32_t)LINUX_AT_FDCWD)
        return linux_fstat((uint64_t)(uint32_t)(int32_t)dirfd, stbuf);

    /*
     * ⚠️ 必须按 **32 位有符号** 解释 dirfd。AT_FDCWD 是 -100, 而 x86-64 调用约定下
     * 一个 int 实参只保证**低 32 位**有意义 (调用方常用 `mov $0xffffff9c,%edi`, 高 32 位被清零)。
     * 真机实测 ld.so 传进来的是 0x00000000FFFFFF9C = 4294967196; 按 (int64_t) 比较时
     * 它 != -100 ⇒ 被误判成"真 dirfd" ⇒ 返回 -ENOSYS ⇒ ld.so 报
     * "libc.so.6: cannot open shared object file: Error 38" ⇒ 动态链接全线失败。
     */
    if ((int32_t)dirfd != (int32_t)LINUX_AT_FDCWD)
        return -(long)LINUX_ENOSYS;

    (void)flags;                                /* AT_SYMLINK_NOFOLLOW 等: Banix 无符号链接 */
    return linux_stat(path, stbuf);
}

/*
 * access(21): Banix 没有权限模型 (root 恒可读) ⇒ 存在性 = 可访问。
 * 明确不做 W_OK 的只读挂载判定: vfs_stat_path 不给挂载信息, 而 access(W_OK) 主要
 * 被 configure/autoconf 探测用; 返回"存在即可"比返回 EACCES 更不易误伤。
 */
long linux_access(uint64_t path, uint64_t mode)
{
    if (mode & ~(uint64_t)(LINUX_F_OK | LINUX_X_OK | LINUX_W_OK | LINUX_R_OK))
        return -(long)LINUX_EINVAL;

    char kp[LINUX_PATH_MAX];
    long rc = read_path(path, kp, sizeof kp);
    if (rc != 0)
        return rc;

    struct banix_stat bs;
    int vrc = vfs_stat_path(kp, &bs);
    if (vrc != BANIX_OK)
        return linux_fs_errno(vrc);

    return 0;
}

/*
 * readlink(89): **未实现** —— Banix 的 VFS 没有符号链接, vfs.h 里也没有 readlink
 * 原语。返回 -ENOSYS 是如实回答 (而不是假装成功的空字符串: 那会让调用方以为
 * "空链接")。ld.so 的核心需求是 open/stat, 不依赖它。
 */
long linux_readlink(uint64_t path, uint64_t buf, uint64_t bufsiz)
{
    (void)path;
    (void)buf;
    (void)bufsiz;
    return -(long)LINUX_ENOSYS;
}
