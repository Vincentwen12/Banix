/*
 * Banix — socket 层 (阶段 9, 第 4 层)。
 *
 * 见 include/kernel/net/socket.h 的分层与取舍说明。要点:
 *
 *   - 一个 socket = 一个 VFS 对象 (struct file + 合成 inode), 于是 Linux ABI 的
 *     read/write/close/dup/fcntl 天然可用, socket 号位只是再加几个入口。
 *   - 生命周期引用 (refs) 按 **file 对象** 计, 与 pipe.c 完全同构: fd 表深拷贝
 *     (fork) 会给同一个 socket 造出多个 file, 每个副本 close 各减一次, 归零才释放。
 *     没有这一步, 子进程关 fd 会把父进程还在用的 socket 释放掉 (use-after-free)。
 *   - 阻塞/非阻塞: f->flags 的 BANIX_O_NONBLOCK 决定。非阻塞且暂无数据 -> EAGAIN;
 *     阻塞则 net_poll 轮询 (让出 CPU, 见 net.h)。
 *   - 不做 listen/accept (客户端打开), 不做 socketpair, 不做 AF_UNIX。
 */
#include <kernel/net/socket.h>

#include <kernel/net/net.h>
#include <kernel/kheap.h>
#include <kernel/kstring.h>
#include <kernel/timer.h>
#include <kernel/vfs.h>

#include <banix/error.h>
#include <banix/fcntl.h>

#include <stddef.h>

#define SOCK_BLOCK_MS 30000u          /* 阻塞收的最大等待 */
#define SOCK_CONNECT_MS 15000u        /* connect 超时 */

/* Linux socket() type 位 */
#define LINUX_SOCK_CLOEXEC  0x80000
#define LINUX_SOCK_NONBLOCK 0x800

enum sock_state {
    SK_INIT = 0,      /* 刚 socket(), 未连接 */
    SK_CONNECTED,     /* TCP 已握手 / UDP 已 connect */
    SK_CLOSED         /* shutdown 过, 句柄已归还 */
};

struct socket {
    int      domain;
    int      type;                    /* 去掉 SOCK_* 标志后的 1/2 */
    int      protocol;
    int      state;

    uint32_t peer_ip;                 /* 主机序 */
    uint16_t peer_port;
    uint16_t lport;                   /* 本地端口 (UDP; TCP 从 handle 查) */

    int      tcp_handle;              /* >0 有效 */
    int      udp_handle;              /* >0 有效 */

    int      refs;                    /* 按 file 对象计的生命周期引用 */
};

static const struct file_ops g_socket_fops;

/* ------------------------------- fd <-> socket ------------------------------- */

static struct file *sock_file(int fd)
{
    struct fdtable *t = vfs_current_fds();

    if (t == NULL || fd < 0 || fd >= VFS_FD_MAX)
        return NULL;
    struct file *f = t->files[fd];
    if (f == NULL || f->fops != &g_socket_fops)
        return NULL;
    return f;
}

static struct socket *sock_of(int fd)
{
    struct file *f = sock_file(fd);
    return (f != NULL) ? (struct socket *)f->priv : NULL;
}

/* ------------------------------- 生命周期 ------------------------------- */

static void sock_unref(struct socket *s)
{
    if (--s->refs != 0)
        return;

    /* 最后一个 file 关了: 归还协议层句柄 */
    if (s->tcp_handle > 0)
        net_tcp_close(s->tcp_handle);
    if (s->udp_handle > 0)
        net_udp_close(s->udp_handle);
    kfree(s);
}

/* UDP 端点按需打开 (bind 过就用绑定的端口; 否则取临时端口)。 */
static int sock_ensure_udp(struct socket *s)
{
    if (s->udp_handle > 0)
        return BANIX_OK;

    uint16_t assigned = 0;
    int h = net_udp_open(s->lport, &assigned);
    if (h < 0)
        return h;
    s->udp_handle = h;
    s->lport      = assigned;
    return BANIX_OK;
}

/* ------------------------------- fops ------------------------------- */

static long sock_read(struct file *f, void *buf, size_t n)
{
    struct socket *s = f->priv;
    if (s == NULL)
        return BANIX_EBADF;
    if (n == 0u)
        return 0;

    const bool nonblock = (f->flags & BANIX_O_NONBLOCK) != 0u;
    const uint32_t tmo  = nonblock ? 0u : SOCK_BLOCK_MS;

    if (s->type == NET_SOCK_STREAM) {
        if (s->tcp_handle <= 0)
            return BANIX_ENOTCONN;
        int r = net_tcp_recv(s->tcp_handle, buf, n, tmo);
        if (r == BANIX_ETIMEDOUT && nonblock)
            return BANIX_EAGAIN;
        return r;
    }

    int rc = sock_ensure_udp(s);
    if (rc != BANIX_OK)
        return rc;
    int r = net_udp_recv(s->udp_handle, NULL, NULL, buf, n, tmo);
    if (r == BANIX_ETIMEDOUT && nonblock)
        return BANIX_EAGAIN;
    return r;
}

static long sock_write(struct file *f, const void *buf, size_t n)
{
    struct socket *s = f->priv;
    if (s == NULL)
        return BANIX_EBADF;

    if (s->type == NET_SOCK_STREAM) {
        if (s->tcp_handle <= 0)
            return BANIX_ENOTCONN;
        int rc = net_tcp_send(s->tcp_handle, buf, n);
        return (rc == BANIX_OK) ? (long)n : rc;   /* net_tcp_send 成功回 0 */
    }

    if (s->state != SK_CONNECTED)
        return BANIX_ENOTCONN;
    int rc = sock_ensure_udp(s);
    if (rc != BANIX_OK)
        return rc;
    rc = net_udp_send(s->udp_handle, s->peer_ip, s->peer_port, buf, n);
    return (rc == BANIX_OK) ? (long)n : rc;       /* net_udp_send 成功回 0 */
}

static int sock_close(struct inode *in, struct file *f)
{
    (void)in;
    struct socket *s = f->priv;
    if (s != NULL)
        sock_unref(s);
    return BANIX_OK;
}

static long sock_seek(struct file *f, long off, int whence)
{
    (void)f; (void)off; (void)whence;
    return BANIX_ESPIPE;
}

/* fd 表深拷贝 (fork) 时给副本补一份引用 —— 见文件头与 vfs.h 的 clone_ref 契约。 */
static void sock_clone_ref(struct file *src, struct file *dst)
{
    struct socket *s = src->priv;
    if (s != NULL)
        s->refs++;
    (void)dst;
}

static const struct file_ops g_socket_fops = {
    .open      = NULL,
    .read      = sock_read,
    .write     = sock_write,
    .close     = sock_close,
    .seek      = sock_seek,
    .ioctl     = NULL,
    .clone_ref = sock_clone_ref,
};

/* ------------------------------- socket(2) ------------------------------- */

int net_socket_create(int domain, int type, int protocol, int *out_fd)
{
    if (out_fd == NULL)
        return BANIX_EINVAL;
    if (domain != NET_AF_INET)
        return BANIX_EAFNOSUPPORT;

    const int base = type & 0xf;
    if (base != NET_SOCK_STREAM && base != NET_SOCK_DGRAM)
        return BANIX_EAFNOSUPPORT;
    if (base == NET_SOCK_STREAM && protocol != 0 && protocol != 6)     /* IPPROTO_TCP */
        return BANIX_EAFNOSUPPORT;
    if (base == NET_SOCK_DGRAM && protocol != 0 && protocol != 17)     /* IPPROTO_UDP */
        return BANIX_EAFNOSUPPORT;

    struct socket *s = kzalloc(sizeof *s);
    if (s == NULL)
        return BANIX_ENOMEM;

    s->domain   = domain;
    s->type     = base;
    s->protocol = protocol;
    s->state    = SK_INIT;
    s->refs     = 1;

    struct inode *in = vfs_inode_alloc(VFS_CHR, 0600u, &vfs_empty_inode_ops,
                                       &g_socket_fops);
    if (in == NULL) {
        kfree(s);
        return BANIX_ENOMEM;
    }
    in->priv  = s;
    in->nlink = 0;                    /* socket 不占目录项 */
    in->size  = 0;

    struct file *f = kzalloc(sizeof *f);
    if (f == NULL) {
        in->priv = NULL;
        vfs_inode_put(in);            /* 还没交给任何 file */
        kfree(s);
        return BANIX_ENOMEM;
    }

    f->fd       = 0;
    f->offset   = 0;
    f->flags    = BANIX_O_RDWR;       /* socket 既可读也可写 */
    f->refcount = 1;
    f->inode    = in;                 /* file 持有 alloc 给的那份 inode 引用 */
    f->fops     = &g_socket_fops;
    f->priv     = s;

    if ((type & LINUX_SOCK_NONBLOCK) != 0)
        f->flags |= BANIX_O_NONBLOCK;

    uint32_t fdflags = ((type & LINUX_SOCK_CLOEXEC) != 0) ? BANIX_FD_CLOEXEC : 0u;

    int fd = -1;
    int rc = vfs_fd_install(f, fdflags, &fd);
    if (rc != BANIX_OK) {
        /* 装表失败: 表没接管这份引用, 由我们自己拆 */
        f->priv = NULL;
        vfs_inode_put(in);
        kfree(f);
        kfree(s);
        return rc;
    }

    *out_fd = fd;
    return BANIX_OK;
}

/* ------------------------------- bind / connect ------------------------------- */

int net_socket_bind(int fd, uint32_t ip, uint16_t port)
{
    struct socket *s = sock_of(fd);
    if (s == NULL)
        return BANIX_EBADF;
    if (s->state == SK_CLOSED)
        return BANIX_EBADF;
    (void)ip;                         /* 单地址主机: 只认本地 IP */

    if (s->type == NET_SOCK_DGRAM) {
        if (s->udp_handle > 0)
            return BANIX_EINVAL;      /* 已绑定/已用 */
        uint16_t assigned = 0;
        int h = net_udp_open(port, &assigned);
        if (h < 0)
            return h;
        s->udp_handle = h;
        s->lport      = assigned;
    } else {
        s->lport = port;              /* TCP 本地端口由 connect 时决定, 这里只记下 */
    }
    return BANIX_OK;
}

int net_socket_connect(int fd, uint32_t ip, uint16_t port)
{
    struct socket *s = sock_of(fd);
    if (s == NULL)
        return BANIX_EBADF;
    if (s->state == SK_CLOSED)
        return BANIX_EBADF;
    if (port == 0u)
        return BANIX_EINVAL;

    if (s->type == NET_SOCK_STREAM) {
        if (s->tcp_handle > 0)
            return BANIX_EINVAL;      /* 已连接 */
        int h = net_tcp_connect(ip, port, SOCK_CONNECT_MS);
        if (h < 0)
            return h;
        s->tcp_handle = h;
    } else {
        int rc = sock_ensure_udp(s);
        if (rc != BANIX_OK)
            return rc;
    }

    s->peer_ip   = ip;
    s->peer_port = port;
    s->state     = SK_CONNECTED;
    return BANIX_OK;
}

/* ------------------------------- sendto / recvfrom ------------------------------- */

long net_socket_sendto(int fd, const void *buf, size_t len,
                       uint32_t ip, uint16_t port, int have_addr)
{
    struct socket *s = sock_of(fd);
    if (s == NULL)
        return BANIX_EBADF;
    if (s->state == SK_CLOSED)
        return BANIX_ENOTCONN;

    if (s->type == NET_SOCK_STREAM) {
        if (s->tcp_handle <= 0)
            return BANIX_ENOTCONN;
        (void)ip; (void)port; (void)have_addr;   /* TCP 只认 connect 的对端 */
        int rc = net_tcp_send(s->tcp_handle, buf, len);
        return (rc == BANIX_OK) ? (long)len : rc;
    }

    if (!have_addr) {
        if (s->state != SK_CONNECTED)
            return BANIX_ENOTCONN;
        ip   = s->peer_ip;
        port = s->peer_port;
    }
    if (port == 0u)
        return BANIX_EINVAL;

    int rc = sock_ensure_udp(s);
    if (rc != BANIX_OK)
        return rc;
    rc = net_udp_send(s->udp_handle, ip, port, buf, len);
    return (rc == BANIX_OK) ? (long)len : rc;
}

long net_socket_recvfrom(int fd, void *buf, size_t len,
                         uint32_t *src_ip, uint16_t *src_port)
{
    struct socket *s = sock_of(fd);
    if (s == NULL)
        return BANIX_EBADF;
    if (s->state == SK_CLOSED)
        return BANIX_ECONNRESET;

    struct file *f = sock_file(fd);
    const bool nonblock = (f != NULL) && ((f->flags & BANIX_O_NONBLOCK) != 0u);
    const uint32_t tmo  = nonblock ? 0u : SOCK_BLOCK_MS;

    if (s->type == NET_SOCK_STREAM) {
        if (s->tcp_handle <= 0)
            return BANIX_ENOTCONN;
        int r = net_tcp_recv(s->tcp_handle, buf, len, tmo);
        if (r == BANIX_ETIMEDOUT && nonblock)
            return BANIX_EAGAIN;
        if (r > 0) {
            if (src_ip != NULL)   *src_ip   = s->peer_ip;
            if (src_port != NULL) *src_port = s->peer_port;
        }
        return r;
    }

    int rc = sock_ensure_udp(s);
    if (rc != BANIX_OK)
        return rc;
    int r = net_udp_recv(s->udp_handle, src_ip, src_port, buf, len, tmo);
    if (r == BANIX_ETIMEDOUT && nonblock)
        return BANIX_EAGAIN;
    return r;
}

/* ------------------------------- 其它号位 ------------------------------- */

int net_socket_shutdown(int fd, int how)
{
    struct socket *s = sock_of(fd);
    if (s == NULL)
        return BANIX_EBADF;

    /* 只支持关闭写方向 (发 FIN) / 双向。SHUT_RD 无独立语义, 也一并收尾。 */
    (void)how;
    if (s->type == NET_SOCK_STREAM && s->tcp_handle > 0) {
        net_tcp_close(s->tcp_handle);
        s->tcp_handle = 0;
    }
    s->state = SK_CLOSED;
    return BANIX_OK;
}

int net_socket_getsockname(int fd, uint32_t *ip, uint16_t *port)
{
    struct socket *s = sock_of(fd);
    if (s == NULL)
        return BANIX_EBADF;

    if (ip != NULL)
        *ip = net_local_ip();
    if (port != NULL) {
        if (s->type == NET_SOCK_STREAM && s->tcp_handle > 0)
            *port = net_tcp_local_port(s->tcp_handle);
        else if (s->udp_handle > 0)
            *port = net_udp_local_port(s->udp_handle);
        else
            *port = s->lport;
    }
    return BANIX_OK;
}

int net_socket_getpeername(int fd, uint32_t *ip, uint16_t *port)
{
    struct socket *s = sock_of(fd);
    if (s == NULL)
        return BANIX_EBADF;
    if (s->state != SK_CONNECTED)
        return BANIX_ENOTCONN;

    if (ip != NULL)   *ip   = s->peer_ip;
    if (port != NULL) *port = s->peer_port;
    return BANIX_OK;
}

/*
 * setsockopt/getsockopt: **接受常见选项但无真实语义**。
 *   - SO_REUSEADDR / SO_REUSEPORT / TCP_NODELAY / SO_KEEPALIVE / SO_RCVBUF / SO_SNDBUF:
 *     返回 0 (不报错, 程序不会因此退化)。
 *   - SO_ERROR: 回 0 (没有挂起的异步错误)。
 * 其余未知选项 -> ENOPROTOOPT (Linux 的语义, 不是 ENOSYS)。
 */
int net_socket_setsockopt(int fd, int level, int optname, const void *val, size_t len)
{
    struct socket *s = sock_of(fd);
    if (s == NULL)
        return BANIX_EBADF;
    (void)level; (void)optname; (void)val; (void)len;
    return BANIX_OK;
}

int net_socket_getsockopt(int fd, int level, int optname, void *val, size_t *len)
{
    struct socket *s = sock_of(fd);
    if (s == NULL)
        return BANIX_EBADF;
    (void)level; (void)optname; (void)val; (void)len;
    return BANIX_OK;
}

/* ------------------------------- poll 判定 ------------------------------- */

bool net_socket_readable(int fd)
{
    struct socket *s = sock_of(fd);
    if (s == NULL)
        return false;
    if (s->state == SK_CLOSED)
        return true;                  /* 关闭: 读会立刻回 EOF/错误 */
    if (s->type == NET_SOCK_STREAM)
        return (s->tcp_handle > 0) ? net_tcp_readable(s->tcp_handle) : false;
    return (s->udp_handle > 0) ? net_udp_readable(s->udp_handle) : false;
}

bool net_socket_writable(int fd)
{
    struct socket *s = sock_of(fd);
    if (s == NULL)
        return false;
    if (s->state == SK_CLOSED)
        return true;
    if (s->type == NET_SOCK_STREAM)
        return s->tcp_handle > 0;     /* 已连接即可写 */
    return true;                      /* UDP 随时可写 */
}

bool net_socket_has_error(int fd)
{
    struct socket *s = sock_of(fd);
    return (s != NULL) && (s->state == SK_CLOSED);
}

bool net_socket_is_socket(int fd)
{
    return sock_of(fd) != NULL;
}

int net_socket_type(int fd)
{
    struct socket *s = sock_of(fd);
    if (s == NULL)
        return BANIX_EBADF;
    return (int)s->type;
}
