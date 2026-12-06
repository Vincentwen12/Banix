#ifndef BANIX_KERNEL_NET_SOCKET_H
#define BANIX_KERNEL_NET_SOCKET_H

/*
 * Banix — socket 层 (阶段 9, 第 4 层)。
 *
 * 把 UDP/TCP 端点包装成 VFS 对象 (struct file), 使 Linux ABI 的 socket 号位
 * (socket/connect/bind/sendto/recvfrom/...) 能像操作普通 fd 一样操作网络。
 *
 * 分层:
 *   Linux syscall (linux_syscall.c)   —— 用户指针 <-> 内核缓冲, sockaddr 解析, errno
 *          |  (本头)
 *   socket.c                          —— socket 对象 + fops + 阻塞/非阻塞语义
 *          |
 *   tcp.c / udp.c                     —— 端点收发
 *
 * 只支持 AF_INET (domain=2), SOCK_STREAM(1)/SOCK_DGRAM(2)。不做 listen/accept
 * (客户端打开), 不做 socketpair, 不做 AF_UNIX。不做 setsockopt 的真实语义
 * (接受并忽略常见选项)。
 *
 * 本文件里的地址一律用 **主机序** 的 uint32_t 表示点分四段数值
 * (a<<24|b<<16|c<<8|d), 端口是主机序 uint16_t —— 与 net.h 的约定一致;
 * 用户态 sockaddr_in 的转换 (大端) 由 linux_syscall.c 负责。
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* socket(2) 的 domain/type (Linux x86-64 数值) */
#define NET_AF_INET   2
#define NET_SOCK_STREAM 1
#define NET_SOCK_DGRAM  2

/*
 * 造一个 socket 并装进当前线程的 fd 表。成功 0 且 *out_fd 拿到 fd;
 * 失败返回负 BANIX_E* (EAFNOSUPPORT 域/类型不支持, EMFILE fd 表满, ENOMEM)。
 */
int net_socket_create(int domain, int type, int protocol, int *out_fd);

/* bind(fd, ip, port): 本地端口绑定。UDP 立即生效; TCP 记录本地端口 (connect 时用)。 */
int net_socket_bind(int fd, uint32_t ip, uint16_t port);

/* connect(fd, ip, port): TCP 三次握手 (阻塞); UDP 只记录对端 (可在 send/recv 里省略地址)。 */
int net_socket_connect(int fd, uint32_t ip, uint16_t port);

/*
 * sendto/recvfrom。have_addr=1 时用显式 ip/port, 否则用 connect 记下的对端。
 * 返回发出的字节数 / 收到的字节数; 负 BANIX_E* (ENOTCONN 无对端, EAGAIN 非阻塞暂无数据)。
 */
long net_socket_sendto(int fd, const void *buf, size_t len,
                       uint32_t ip, uint16_t port, int have_addr);
long net_socket_recvfrom(int fd, void *buf, size_t len,
                         uint32_t *src_ip, uint16_t *src_port);

/* shutdown(fd, how): 只支持关闭写方向 (发 FIN)。成功 0。 */
int net_socket_shutdown(int fd, int how);

int net_socket_getsockname(int fd, uint32_t *ip, uint16_t *port);
int net_socket_getpeername(int fd, uint32_t *ip, uint16_t *port);

/* setsockopt/getsockopt: 接受常见选项 (SO_REUSEADDR/TCP_NODELAY/...), 不做真实语义。 */
int net_socket_setsockopt(int fd, int level, int optname, const void *val, size_t len);
int net_socket_getsockopt(int fd, int level, int optname, void *val, size_t *len);

/*
 * 给 poll/ppoll 用的纯判定 (无副作用, 不吃数据)。
 * fd 不是 socket -> false。readable: TCP 有数据/对端 FIN/连接已断; UDP 有数据报。
 */
bool net_socket_readable(int fd);
bool net_socket_writable(int fd);
bool net_socket_has_error(int fd);
bool net_socket_is_socket(int fd);

/*
 * 类型判定 (给 sendmsg/recvmsg 用): 返回 NET_SOCK_STREAM / NET_SOCK_DGRAM;
 * fd 不是 socket 返回负 BANIX_EBADF。
 * 为什么需要它: 流式 socket 允许把**一条**消息拆成多次发送, 数据报 socket 不允许
 * (拆开就变成两个数据报) —— 这个区别只能从类型上看出来。
 */
int net_socket_type(int fd);

#endif /* BANIX_KERNEL_NET_SOCKET_H */
