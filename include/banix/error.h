#ifndef BANIX_ERROR_H
#define BANIX_ERROR_H

/*
 * 统一错误码。
 *
 * 约定: 返回 int 的接口, 0 = 成功 (BANIX_OK), 负数为错误。
 * 与 Linux 的 -errno 风格一致, 便于将来往 POSIX 层映射。
 */

#define BANIX_OK          0
#define BANIX_EPERM     (-1)   /* 权限不足 (共享内存 attach 校验失败等) */
#define BANIX_ENOENT    (-2)   /* 名字/句柄不存在 */
#define BANIX_EAGAIN    (-3)   /* 非阻塞且当前不可用 (队满/队空) */
#define BANIX_EMSGSIZE  (-4)   /* 消息超过 BANIX_MSG_MAX */
#define BANIX_EINVAL    (-5)   /* 参数非法 */
#define BANIX_EBUSY     (-6)   /* 对象仍在使用 (仍被 attach 等) */
#define BANIX_ENOSPC    (-7)   /* 对象池/缓冲已满 */
#define BANIX_EFAULT    (-8)   /* 地址无效 */
#define BANIX_ENOMEM    (-9)   /* 物理页/堆不足 */
#define BANIX_ENOSYS    (-10)  /* 尚未实现 */
#define BANIX_ETIMEDOUT (-11)  /* 超时 */

/*
 * 以下是阶段 4/5 追加的码。**号位一次性分配完毕, 避免各阶段各加各的而撞号**;
 * 只增不改, 且永远不复用已废弃的号位。
 * 注意与 Linux errno 的**数值不同** —— 我们的编号是 Banix 自己的顺序, 这不是
 * 疏漏: 现有 -1..-11 早就与 Linux 不同了, 现在硬套 Linux 数字反而会破坏既有代码。
 * 将来与 Linux 的对应关系由 include/banix/abi.h 的 ABI 兼容层做**映射**,
 * 而不是让两边共享号位。
 */
#define BANIX_ENOEXEC     (-12)  /* 可执行格式非法 (魔数/版本/架构/段越界/入口越界) */
#define BANIX_EBADF       (-13)  /* 文件描述符非法 */
#define BANIX_EISDIR      (-14)  /* 该操作不适用于目录 (例如把目录当文件读) */
#define BANIX_EROFS       (-15)  /* 只读文件系统上尝试写 */
#define BANIX_EMFILE      (-16)  /* 本进程的 fd 表已满 (VFS_FD_MAX) */
#define BANIX_ENAMETOOLONG (-17) /* 路径或文件名过长 */
#define BANIX_EEXIST      (-18)  /* 已存在 (O_CREAT|O_EXCL / mkdir) */
#define BANIX_ENOTDIR     (-19)  /* 路径中间某一段不是目录 */
#define BANIX_ENOTEMPTY   (-20)  /* 目录非空 (rmdir) */
#define BANIX_ELOOP       (-21)  /* 路径层级过深 / 符号链接成环 */
#define BANIX_EPIPE       (-22)  /* 管道读端已全部关闭 */
#define BANIX_EACCES      (-23)  /* 权限位不允许 (例如文件不可执行) */
#define BANIX_ENOTTY      (-24)  /* ioctl 用在不支持的对象上 */
#define BANIX_ESPIPE      (-25)  /* 在管道/设备上 seek */
#define BANIX_ECHILD      (-26)  /* 没有这个子进程 (waitpid 找不到/已回收) */
#define BANIX_ENETUNREACH (-27)  /* 网络不可达 (ICMP dest-unreachable / 无路由) */
#define BANIX_ECONNREFUSED (-28) /* 连接被拒 (TCP RST) */
#define BANIX_ECONNRESET  (-29)  /* 连接被对端重置 */
#define BANIX_EADDRINUSE  (-30)  /* 地址/端口已被占用 */
#define BANIX_ENOTCONN    (-31)  /* 套接字未连接 */
#define BANIX_EAFNOSUPPORT (-32) /* 地址族不支持 */

static inline const char *banix_strerror(int err)
{
    switch (err) {
    case BANIX_OK:        return "OK";
    case BANIX_EPERM:     return "EPERM";
    case BANIX_ENOENT:    return "ENOENT";
    case BANIX_EAGAIN:    return "EAGAIN";
    case BANIX_EMSGSIZE:  return "EMSGSIZE";
    case BANIX_EINVAL:    return "EINVAL";
    case BANIX_EBUSY:     return "EBUSY";
    case BANIX_ENOSPC:    return "ENOSPC";
    case BANIX_EFAULT:    return "EFAULT";
    case BANIX_ENOMEM:    return "ENOMEM";
    case BANIX_ENOSYS:    return "ENOSYS";
    case BANIX_ETIMEDOUT: return "ETIMEDOUT";
    case BANIX_ENOEXEC:     return "ENOEXEC";
    case BANIX_EBADF:       return "EBADF";
    case BANIX_EISDIR:      return "EISDIR";
    case BANIX_EROFS:       return "EROFS";
    case BANIX_EMFILE:      return "EMFILE";
    case BANIX_ENAMETOOLONG: return "ENAMETOOLONG";
    case BANIX_EEXIST:      return "EEXIST";
    case BANIX_ENOTDIR:     return "ENOTDIR";
    case BANIX_ENOTEMPTY:   return "ENOTEMPTY";
    case BANIX_ELOOP:       return "ELOOP";
    case BANIX_EPIPE:       return "EPIPE";
    case BANIX_EACCES:      return "EACCES";
    case BANIX_ENOTTY:      return "ENOTTY";
    case BANIX_ESPIPE:      return "ESPIPE";
    case BANIX_ECHILD:      return "ECHILD";
    case BANIX_ENETUNREACH: return "ENETUNREACH";
    case BANIX_ECONNREFUSED: return "ECONNREFUSED";
    case BANIX_ECONNRESET:  return "ECONNRESET";
    case BANIX_EADDRINUSE:  return "EADDRINUSE";
    case BANIX_ENOTCONN:    return "ENOTCONN";
    case BANIX_EAFNOSUPPORT: return "EAFNOSUPPORT";
    default:              return "UNKNOWN";
    }
}

#endif /* BANIX_ERROR_H */
