#ifndef BANIX_FCNTL_H
#define BANIX_FCNTL_H

/*
 * ============================ open 标志 / lseek 基准 (阶段 5) ============================
 *
 * 数值刻意取 Linux x86_64 的常用值。理由: 阶段 7 要做 Linux ABI 兼容层
 * (见 include/banix/abi.h), 到那时**用户态二进制里编进去的就是这些常数**;
 * 现在与 Linux 对齐, 那一层就只需要映射系统调用号, 不必再去改这些位。
 * (注意: 错误码是另一回事 —— 我们的 BANIX_E* 有自己的编号, 由 ABI 层做映射。)
 * =====================================================================================
 */

/* open() 的访问模式 (低 2 位, 用 st_mode 之外的位) */
#define BANIX_O_RDONLY  0x0000u
#define BANIX_O_WRONLY  0x0001u
#define BANIX_O_RDWR    0x0002u
#define BANIX_O_ACCMODE 0x0003u

/* 创建/截断/追加 */
#define BANIX_O_CREAT   0x0040u
#define BANIX_O_EXCL    0x0080u
#define BANIX_O_TRUNC   0x0200u
#define BANIX_O_APPEND  0x0400u

/* 打开时即定位到末尾 (与 O_APPEND 的区别: 只影响初始偏移, 不影响后续写) */
#define BANIX_O_AT_END  0x0800u

/* 非阻塞: 管道读写在此标志下不睡眠, 不可用返回 BANIX_EAGAIN */
#define BANIX_O_NONBLOCK 0x1000u

/* 执行时关闭 (FD_CLOEXEC 的 open 变体); 阶段 4/5 只记录, 由 SYS_exec 清理 */
#define BANIX_O_CLOEXEC 0x80000u

/* 目录专用 (阶段 5 允许, 但只读) */
#define BANIX_O_DIRECTORY 0x10000u

/* lseek 的 whence */
#define BANIX_SEEK_SET 0
#define BANIX_SEEK_CUR 1
#define BANIX_SEEK_END 2

/* fcntl 命令 (阶段 5 只用得到前两个; 其余预留给阶段 7) */
#define BANIX_F_DUPFD   0
#define BANIX_F_GETFD   1
#define BANIX_F_SETFD   2
#define BANIX_F_GETFL   3
#define BANIX_F_SETFL   4

/* fd 标志位 (fd_flags[] 里保存的值) */
#define BANIX_FD_CLOEXEC 0x0001u

#endif /* BANIX_FCNTL_H */
