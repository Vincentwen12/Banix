#ifndef BANIX_STAT_H
#define BANIX_STAT_H

#include <stdint.h>

/*
 * ============================ stat / 目录项 ABI (阶段 5) ============================
 *
 * 跨边界稳定契约。规则同 include/banix/ 其他头: 只追加、不重排、不复用废弃字段;
 * 任何布局变化必须提升 BANIX_STAT_ABI_VERSION。
 *
 * 为什么 st_mode 里既放类型又放权限: 沿用 UNIX 的做法 —— 高 4 位是文件类型,
 * 低 12 位是权限(rwxrwxrwx + setuid/setgid/sticky 预留)。这样 st_mode 一个数就能
 * 同时回答"这是什么"和"谁能干什么", 用户态的 ls 不必再查两次。
 * =================================================================================
 */

#define BANIX_STAT_ABI_VERSION 1u

/* 文件类型 (st_mode 高位) */
#define BANIX_S_IFMT    0xF000u
#define BANIX_S_IFREG   0x8000u   /* 普通文件 */
#define BANIX_S_IFDIR   0x4000u   /* 目录 */
#define BANIX_S_IFCHR   0x2000u   /* 字符设备 (控制台等) */
#define BANIX_S_IFPIPE  0x1000u   /* 管道 */
/*
 * 符号链接 (2026-10-06 补)
 *
 * 这个常量**一直缺失**, 后果不是"少一个功能"而是**盘上的 usrmerge 布局解析不了**:
 * Ubuntu 的 /usr/bin/python3 是指向 python3.10 的软链, 内核不认 S_IFLNK 就找不到它,
 * 只能靠 tools/rootfs/fetch_deps.py **预先物化成真文件**绕过去(真机日志:
 * `bash: python3: command not found` / 127)。
 * 现在补上: ext2 读链接内容 + VFS lookup 跟随(深度上限 8, 环 => BANIX_ELOOP),
 * getdents64 的 d_type 映射由 sync-core 那层加 S_IFLNK -> DT_LNK(10)。
 * 注: 间接块暂不实现 —— tools/rootfs/ext2_mkfs.py 只产短链(内联 / 单块)。
 */
#define BANIX_S_IFLNK   0xA000u   /* 符号链接 */

/* 权限位 (低 12 位; 高 3 位 setuid/setgid/sticky 阶段 5 保留不用) */
#define BANIX_S_ISUID   0x0800u
#define BANIX_S_ISGID   0x0400u
#define BANIX_S_ISVTX   0x0200u
#define BANIX_S_IRUSR   0x0100u
#define BANIX_S_IWUSR   0x0080u
#define BANIX_S_IXUSR   0x0040u
#define BANIX_S_IRGRP   0x0020u
#define BANIX_S_IWGRP   0x0010u
#define BANIX_S_IXGRP   0x0008u
#define BANIX_S_IROTH   0x0004u
#define BANIX_S_IWOTH   0x0002u
#define BANIX_S_IXOTH   0x0001u

/* 常用组合 */
#define BANIX_S_IRWXU   (BANIX_S_IRUSR | BANIX_S_IWUSR | BANIX_S_IXUSR)
#define BANIX_S_IRWXG   (BANIX_S_IRGRP | BANIX_S_IWGRP | BANIX_S_IXGRP)
#define BANIX_S_IRWXO   (BANIX_S_IROTH | BANIX_S_IWOTH | BANIX_S_IXOTH)
#define BANIX_S_IRWXUGO (BANIX_S_IRWXU | BANIX_S_IRWXG | BANIX_S_IRWXO)

/* 类型判定宏 (内核与用户态共用) */
#define BANIX_S_ISREG(m)  (((m) & BANIX_S_IFMT) == BANIX_S_IFREG)
#define BANIX_S_ISDIR(m)  (((m) & BANIX_S_IFMT) == BANIX_S_IFDIR)
#define BANIX_S_ISCHR(m)  (((m) & BANIX_S_IFMT) == BANIX_S_IFCHR)
#define BANIX_S_ISPIPE(m) (((m) & BANIX_S_IFMT) == BANIX_S_IFPIPE)
#define BANIX_S_ISLNK(m)  (((m) & BANIX_S_IFMT) == BANIX_S_IFLNK)

/*
 * 字段顺序**冻结**。reserved[4] 是给将来扩展留的**空洞**: 现在必须写 0,
 * 内核会忽略它; 将来加字段时只能从这里取, 不得打乱既有顺序。
 * 时间戳单位是**秒** (阶段 5 没有 sub-second 精度, 用 0 表示未知)。
 */
struct banix_stat {
    uint32_t st_mode;      /* 类型 + 权限 (BANIX_S_IF* | 权限位) */
    uint32_t st_uid;       /* 所有者; 阶段 5 恒 0 (root) */
    uint32_t st_gid;       /* 组; 阶段 5 恒 0 */
    uint32_t st_size;      /* 字节数; 目录用条目字节数, 无意义时可为 0 */
    uint64_t st_ino;       /* inode 号 (在挂载内唯一, 不保证跨挂载唯一) */
    uint64_t st_atime;     /* 最近访问 (秒) */
    uint64_t st_mtime;     /* 最近修改 (秒) */
    uint64_t st_ctime;     /* 最近状态变更 (秒) */
    uint32_t reserved[4];  /* 必须为 0 */
};

/*
 * 目录项。**读目录的约定**: 在目录 fd 上调用 read() 时, **每次返回恰好一条**
 * 本结构 (fd 偏移当作条目序号, 读完返回 0)。不做 getdents 那样的变长批量,
 * 因为"一次一条"最容易断言、也最好让用户态遍历。
 *
 * d_reclen 保留"记录长度"语义 (供将来做批量读时遍历用), 现在恒为 sizeof(struct banix_dirent)。
 * d_name 恒以 NUL 结尾; d_namlen 是**不含 NUL** 的长度。
 */
struct banix_dirent {
    uint64_t d_ino;        /* inode 号 */
    uint32_t d_type;       /* BANIX_S_IF* 类型 */
    uint32_t d_reclen;     /* 本记录长度 (当前 = sizeof(struct banix_dirent)) */
    uint32_t d_namlen;     /* 名字长度, 不含结尾 NUL */
    uint32_t reserved;     /* 必须为 0 */
    char     d_name[256];  /* NUL 结尾的名字 */
};

#endif /* BANIX_STAT_H */
