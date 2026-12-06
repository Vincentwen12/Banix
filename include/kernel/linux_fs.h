#ifndef BANIX_KERNEL_LINUX_FS_H
#define BANIX_KERNEL_LINUX_FS_H

#include <stddef.h>
#include <stdint.h>

/*
 * ============ Linux ABI / L1b 文件与目录类号位 (ld.so 的最小集) ============
 *
 * 本头 + src/kernel/linux/linux_fs.c 由 acpi-madt 独占。`linux_syscall.c`(dispatch)
 * 与 `include/banix/linux.h`(号位宏) 归 arch-cpu, **本文件不改那两个**。
 *
 * 号位 (arch-cpu 在 include/banix/linux.h 追加宏, 这里只写数值供对照):
 *      open 2 · close 3 · stat 4 · fstat 5 · lseek 8 · access 21
 *      readlink 89 · openat 257 · newfstatat 262
 *
 * 纪律:
 *   - 全部经既有 vfs_* / fd 表 / copy_*_user, **不造第二套**;
 *   - 失败一律 `-(long)LINUX_E*`, **绝不 panic**;
 *   - **Linux errno ≠ Banix errno**: Linux EFAULT 14 / EINVAL 22 / ENOSYS 38,
 *     而 Banix 是 -8 / -5 / -10 ⇒ 必须经 linux_errno() 显式转换, 不许混用。
 *
 * ---------------------------------------------------------------------------
 * 一处不能靠"数值巧合"的地方
 * ---------------------------------------------------------------------------
 * `struct stat` 必须是 **Linux x86-64 的 144 字节布局**, 逐字段填;
 * Banix 的 `struct banix_stat`(见 include/banix/stat.h) **布局完全不同**,
 * 既不能 memcpy 也不能靠字段名相似就照抄。
 */

/* ---------- dispatch 侧按这些签名调用 (冻结) ---------- */
long linux_openat(uint64_t dirfd, uint64_t path, uint64_t flags, uint64_t mode);
long linux_open(uint64_t path, uint64_t flags, uint64_t mode);
long linux_close(uint64_t fd);
long linux_lseek(uint64_t fd, uint64_t off, uint64_t whence);
long linux_newfstatat(uint64_t dirfd, uint64_t path, uint64_t stbuf, uint64_t flags);
long linux_fstat(uint64_t fd, uint64_t stbuf);
long linux_stat(uint64_t path, uint64_t stbuf);
/*
 * readlink(89): **未实现, 保留 -ENOSYS** —— 判据与前置条件 (Lead 已批准):
 *
 *   - Banix 的 VFS **没有符号链接**, vfs.h 里也没有 readlink 原语;
 *   - 更根本的是**真 dirfd 的前置条件**: Banix 的路径只相对 cwd 解析, 而且**没有
 *     fd→dentry 的原语**, 无法把 `dirfd + 相对名` 拼成一个真路径 ⇒ 要支持
 *     `openat(dirfd, …)` / `newfstatat(dirfd, …)` 必须**先有 VFS 侧原语**
 *     (例如 `vfs_fd_path(fd, buf, n)`), **不是加个包装就能对的**;
 *   - 所以本模块对真 dirfd 一律 `-ENOSYS`, 只支持 `AT_FDCWD` —— 而那正是
 *     **ld.so / glibc 装载共享库时使用的形式** (真 dirfd 的需求来自 find/du 这类
 *     目录遍历程序, 不是动态链接路径)。
 *
 *   ⇒ **不为"看起来完整"而写未验证的路径。** 等 VFS 侧有了 fd→dentry, 再实现。
 */
long linux_readlink(uint64_t path, uint64_t buf, uint64_t bufsiz);
long linux_access(uint64_t path, uint64_t mode);

/* ---------- Linux 常量 (只写本模块用到的; 不复制整个 ABI 头) ---------- */
#define LINUX_AT_FDCWD        (-100)
#define LINUX_AT_SYMLINK_NOFOLLOW 0x100u
#define LINUX_AT_REMOVEDIR        0x200u
#define LINUX_AT_EMPTY_PATH       0x1000u

/* Linux open(2) 标志 —— 与 Banix 的 BANIX_O_* **数值不同** (例如 NONBLOCK
 * Linux 0x800 / Banix 0x1000), 所以映射必须逐位写, 不许直接透传。 */
#define LINUX_O_RDONLY    0x000000u
#define LINUX_O_WRONLY    0x000001u
#define LINUX_O_RDWR      0x000002u
#define LINUX_O_ACCMODE   0x000003u
#define LINUX_O_CREAT     0x000040u
#define LINUX_O_EXCL      0x000080u
#define LINUX_O_TRUNC     0x000200u
#define LINUX_O_APPEND    0x000400u
#define LINUX_O_NONBLOCK  0x000800u
#define LINUX_O_DIRECTORY 0x010000u
#define LINUX_O_NOFOLLOW  0x020000u
#define LINUX_O_CLOEXEC   0x080000u

/* access(2) 的 mode */
#define LINUX_F_OK 0u
#define LINUX_X_OK 1u
#define LINUX_W_OK 2u
#define LINUX_R_OK 4u

/* 文件类型 (st_mode 高 4 位) —— 显式映射, 见 linux_fs.c 的 type_to_linux() */
#define LINUX_S_IFMT  0xF000u
#define LINUX_S_IFIFO 0x1000u
#define LINUX_S_IFCHR 0x2000u
#define LINUX_S_IFDIR 0x4000u
#define LINUX_S_IFREG 0x8000u

/*
 * Linux x86-64 的 `struct stat`: **必须是 144 字节**。
 * 逐字段与内核 ABI 对齐 (含 __pad0 与尾部 __unused[3]) —— 少一个填充字段就会把
 * 后面所有字段挪位, 而 ld.so 会按固定偏移读 st_mode/st_size。
 */
struct linux_stat {
    uint64_t st_dev;
    uint64_t st_ino;
    uint64_t st_nlink;
    uint32_t st_mode;
    uint32_t st_uid;
    uint32_t st_gid;
    uint32_t __pad0;
    uint64_t st_rdev;
    int64_t  st_size;
    int64_t  st_blksize;
    int64_t  st_blocks;
    int64_t  st_atime;
    uint64_t st_atime_nsec;
    int64_t  st_mtime;
    uint64_t st_mtime_nsec;
    int64_t  st_ctime;
    uint64_t st_ctime_nsec;
    int64_t  __unused[3];
};

_Static_assert(sizeof(struct linux_stat) == 144u,
               "Linux x86-64 struct stat must be exactly 144 bytes");

/* 供本模块与自测使用: Banix errno (负) -> Linux errno (负) */
long linux_fs_errno(int banix_rc);

#endif /* BANIX_KERNEL_LINUX_FS_H */
