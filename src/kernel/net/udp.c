/*
 * Banix — UDP (阶段 9, 第 2 层)。
 *
 * 见 include/kernel/net/net.h 的 UDP API。设计要点:
 *
 *   - 一个"端点"= 一个本地端口 + 一个小的收报队列。后续 socket 层直接建在这上面
 *     (socket 的 sendto/recvfrom 就是它的薄封装), 所以这里**不做阻塞语义之外的
 *     策略**, 也不认识 socket。
 *   - 全部在**线程上下文**访问 (net_service 也是线程上下文), 单核下不需要锁。
 *   - 校验和按 RFC 768 算 (含伪首部); 收到时 checksum==0 视为"发送方没算", 接受。
 *     发出去的总是算上, 免得对端 (SLIRP) 挑剔。
 */
#include <kernel/net/net.h>

#include <kernel/kstring.h>
#include <kernel/timer.h>

#include <banix/error.h>

struct udp_dgram {
    uint32_t src_ip;
    uint16_t src_port;
    uint16_t len;
    uint8_t  data[NET_UDP_DGRAM_MAX];
};

struct udp_ep {
    bool     used;
    uint16_t lport;                      /* 主机序 */
    unsigned head;
    unsigned tail;
    struct udp_dgram q[NET_UDP_QUEUE_DEPTH];
};

static struct udp_ep g_eps[16];
#define UDP_EP_MAX 16u

static uint16_t g_eph_port = 49152u;     /* 临时端口起点 (IANA dynamic range) */

/* handle = 下标 + 1 (0 = 无效) */
static struct udp_ep *ep_of(int handle)
{
    if (handle < 1 || (unsigned)handle > UDP_EP_MAX)
        return NULL;
    struct udp_ep *ep = &g_eps[handle - 1];
    return ep->used ? ep : NULL;
}

int net_udp_open(uint16_t lport, uint16_t *assigned_port)
{
    int idx = -1;

    for (unsigned i = 0; i < UDP_EP_MAX; i++) {
        if (!g_eps[i].used) {
            idx = (int)i;
            break;
        }
    }
    if (idx < 0)
        return BANIX_ENOSPC;

    if (lport == 0u) {
        for (unsigned tries = 0; tries < 65536u; tries++) {
            uint16_t p = g_eph_port++;
            if (g_eph_port < 49152u)
                g_eph_port = 49152u;

            bool taken = false;
            for (unsigned j = 0; j < UDP_EP_MAX; j++) {
                if (g_eps[j].used && g_eps[j].lport == p) {
                    taken = true;
                    break;
                }
            }
            if (!taken) {
                lport = p;
                break;
            }
        }
        if (lport == 0u)
            return BANIX_EADDRINUSE;
    } else {
        for (unsigned j = 0; j < UDP_EP_MAX; j++) {
            if (g_eps[j].used && g_eps[j].lport == lport)
                return BANIX_EADDRINUSE;
        }
    }

    memset(&g_eps[idx], 0, sizeof g_eps[idx]);
    g_eps[idx].used  = true;
    g_eps[idx].lport = lport;

    if (assigned_port != NULL)
        *assigned_port = lport;
    return idx + 1;
}

void net_udp_close(int handle)
{
    struct udp_ep *ep = ep_of(handle);
    if (ep != NULL)
        ep->used = false;
}

/* ------------------------------------------------------------------ 发送 */

static uint32_t udp_csum(const uint8_t *udp, size_t udp_len,
                         uint32_t src_ip, uint32_t dst_ip)
{
    uint32_t sum = 0;
    uint8_t  pseudo[12];

    net_wr32(pseudo + 0, src_ip);
    net_wr32(pseudo + 4, dst_ip);
    pseudo[8]  = 0u;
    pseudo[9]  = (uint8_t)NET_IP_PROTO_UDP;
    net_wr16(pseudo + 10, (uint16_t)udp_len);

    sum = net_checksum_add(pseudo, sizeof pseudo, sum);
    sum = net_checksum_add(udp, udp_len, sum);
    return sum;
}

int net_udp_send(int handle, uint32_t dst_ip, uint16_t dst_port,
                 const void *data, size_t len)
{
    struct udp_ep *ep = ep_of(handle);
    if (ep == NULL)
        return BANIX_EBADF;
    if (len > NET_UDP_DGRAM_MAX)
        return BANIX_EMSGSIZE;
    if (data == NULL && len != 0u)
        return BANIX_EINVAL;

    uint8_t buf[sizeof(struct net_udp_hdr) + NET_UDP_DGRAM_MAX];
    const size_t udp_len = sizeof(struct net_udp_hdr) + len;

    struct net_udp_hdr *h = (struct net_udp_hdr *)buf;
    net_wr16((uint8_t *)&h->sport, ep->lport);
    net_wr16((uint8_t *)&h->dport, dst_port);
    net_wr16((uint8_t *)&h->len, (uint16_t)udp_len);
    net_wr16((uint8_t *)&h->checksum, 0u);

    if (len != 0u)
        memcpy(buf + sizeof(struct net_udp_hdr), data, len);

    uint32_t sum = udp_csum(buf, udp_len, net_local_ip(), dst_ip);
    uint16_t cs = net_checksum_finish(sum);
    if (cs == 0u)
        cs = 0xFFFFu;                    /* RFC 768: 算出 0 要换成 0xFFFF */
    net_wr16((uint8_t *)&h->checksum, cs);

    return net_ip_output(dst_ip, NET_IP_PROTO_UDP, buf, udp_len);
}

/* ------------------------------------------------------------------ 接收 */

static void udp_deliver(struct udp_ep *ep, uint32_t src_ip, uint16_t src_port,
                        const uint8_t *payload, size_t len)
{
    if ((ep->tail - ep->head) >= NET_UDP_QUEUE_DEPTH)
        return;                          /* 队满: 丢新报 (调用方没跟上) */

    struct udp_dgram *d = &ep->q[ep->tail % NET_UDP_QUEUE_DEPTH];
    memcpy(d->data, payload, len);
    d->len = (uint16_t)len;
    d->src_ip = src_ip;
    d->src_port = src_port;
    ep->tail++;
}

void net_udp_input(uint32_t src_ip, uint32_t dst_ip, const uint8_t *pkt, size_t len)
{
    (void)dst_ip;

    if (len < sizeof(struct net_udp_hdr))
        return;

    const struct net_udp_hdr *h = (const struct net_udp_hdr *)pkt;
    const uint16_t dport = net_rd16((const uint8_t *)&h->dport);
    const uint16_t sport = net_rd16((const uint8_t *)&h->sport);
    const uint16_t ulen  = net_rd16((const uint8_t *)&h->len);
    const uint16_t ucs   = net_rd16((const uint8_t *)&h->checksum);

    if (ulen < sizeof(struct net_udp_hdr) || ulen > len)
        return;

    if (ucs != 0u) {
        const uint32_t sum = udp_csum(pkt, ulen, src_ip, dst_ip);
        if (net_checksum_finish(sum) != 0u)
            return;                      /* 校验失败, 丢弃 */
    }

    for (unsigned i = 0; i < UDP_EP_MAX; i++) {
        if (g_eps[i].used && g_eps[i].lport == dport) {
            udp_deliver(&g_eps[i], src_ip, sport,
                        pkt + sizeof(struct net_udp_hdr),
                        (size_t)ulen - sizeof(struct net_udp_hdr));
            return;
        }
    }
    /* 没有监听这个端口的端点: 静默丢弃 (不做 ICMP port-unreachable) */
}

int net_udp_recv(int handle, uint32_t *src_ip, uint16_t *src_port,
                 void *buf, size_t len, uint32_t timeout_ms)
{
    struct udp_ep *ep = ep_of(handle);
    if (ep == NULL)
        return BANIX_EBADF;
    if (buf == NULL || len == 0u)
        return BANIX_EINVAL;

    const uint64_t deadline = timer_ms() + timeout_ms;
    unsigned       spin     = 0u;

    /*
     * **先查队列, 再谈超时** (2026-10-31 修).
     *
     * 旧写法是 `while (timer_ms() < deadline) { net_poll(); if (有数据) return; }`。
     * 当 timeout_ms==0 (非阻塞读, 正是 glibc 解析器 poll 之后的 recvfrom, 也是
     * Python settimeout() 的内部实现) 时, deadline==now, 循环体一次都不进 ——
     * 已经躺在队列里的数据报也读不到, 直接返回 ETIMEDOUT。真机现象:
     *   [dbg] udp in 53->49152 ulen=69        (DNS 应答确实到了)
     *   [dbg] udp recv timeout port=49152     (紧接着的 recv 却说没有)
     *   socket.gaierror: [Errno -3]
     * 所以非阻塞路径必须"先看一眼队列", 只有确实为空才谈超时。
     */
    for (;;) {
        if (ep->head != ep->tail) {
            struct udp_dgram *d = &ep->q[ep->head % NET_UDP_QUEUE_DEPTH];
            const size_t n = d->len;

            if (n > len) {
                ep->head++;
                return BANIX_EMSGSIZE;
            }
            memcpy(buf, d->data, n);
            if (src_ip != NULL)
                *src_ip = d->src_ip;
            if (src_port != NULL)
                *src_port = d->src_port;
            ep->head++;
            return (int)n;
        }

        if (timer_ms() >= deadline)
            break;

        net_poll(spin++);
    }

    return BANIX_ETIMEDOUT;
}

/* ------------------------------- socket 层查询 ------------------------------- */

uint16_t net_udp_local_port(int handle)
{
    struct udp_ep *ep = ep_of(handle);
    return (ep != NULL) ? ep->lport : 0u;
}

bool net_udp_readable(int handle)
{
    struct udp_ep *ep = ep_of(handle);
    return (ep != NULL) && (ep->head != ep->tail);
}
