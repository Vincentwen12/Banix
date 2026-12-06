/*
 * Banix — 最小 TCP 客户端 (阶段 9, 第 3 层)。
 *
 * 见 include/kernel/net/net.h 的 API 说明与取舍。要点:
 *
 *   - 只做主动打开 (connect) 的客户端, 不做 listen/accept。
 *   - **停等式**发送: 一次只有一个未确认段 (conn->txseg), 超时按 RTO 重传。
 *     简单、够用; 代价是大文件吞吐受 RTT 限制 (RTO 到期才重传, 不做快速重传)。
 *   - 接收用环形缓冲 + 累积 ACK; 乱序段不回填 (丢弃, 发重复 ACK, 靠对端重传)。
 *   - 收包路径里的 ACK 一律带源 MAC 直接发 (net_ip_output_mac), 不再 ARP, 免得
 *     在 net_service() 里递归收包。
 *   - 线程上下文, 单核无锁。
 */
#include <kernel/net/net.h>

#include <kernel/kstring.h>
#include <kernel/timer.h>

#include <banix/error.h>

#define TCP_CONN_MAX   8u
#define TCP_MSS        1460u
#define TCP_RXBUF      16384u          /* 每连接接收窗口 */
#define TCP_RTO_MS     1000u
#define TCP_SYN_RTO_MS 1000u

enum tcp_state {
    TC_FREE = 0,
    TC_SYN_SENT,
    TC_ESTABLISHED,
    TC_FIN_WAIT_1,
    TC_FIN_WAIT_2,
    TC_CLOSE_WAIT,
    TC_CLOSING,
    TC_TIME_WAIT
};

struct tcp_conn {
    bool     used;
    int      state;

    uint32_t rip;
    uint16_t rport;
    uint16_t lport;

    uint32_t iss;
    uint32_t snd_una;                    /* 最早未确认序号 */
    uint32_t snd_nxt;                    /* 下一个要发的序号 */
    uint32_t rcv_nxt;                    /* 下一个期望收到的序号 */

    /* 停等式: 最后一个"需要重传"的段 (SYN / 数据 / FIN) */
    uint8_t  txseg[20u + TCP_MSS];
    uint16_t txseg_len;
    bool     tx_pending;
    uint64_t tx_deadline;

    uint8_t  rx[TCP_RXBUF];
    uint32_t rx_head;                    /* 已写入的字节数 */
    uint32_t rx_tail;                    /* 已读走的字节数 */

    bool     peer_fin;                   /* 收到过 FIN (EOF 标志) */
    int      err;                        /* RST/ICMP 设的错误码 */
};

static struct tcp_conn g_conns[TCP_CONN_MAX];
static uint16_t g_eph = 49152u;

/* ------------------------------- 序号比较 ------------------------------- */

static bool seq_lt(uint32_t a, uint32_t b) { return (int32_t)(a - b) < 0; }
static bool seq_le(uint32_t a, uint32_t b) { return (int32_t)(a - b) <= 0; }

static struct tcp_conn *conn_of(int handle)
{
    if (handle < 1 || (unsigned)handle > TCP_CONN_MAX)
        return NULL;
    struct tcp_conn *c = &g_conns[handle - 1];
    return c->used ? c : NULL;
}

/* ------------------------------- 发送 ------------------------------- */

static uint16_t tcp_csum(const uint8_t *tcp, size_t tcp_len,
                         uint32_t src_ip, uint32_t dst_ip)
{
    uint8_t  pseudo[12];
    uint32_t sum;

    net_wr32(pseudo + 0, src_ip);
    net_wr32(pseudo + 4, dst_ip);
    pseudo[8]  = 0u;
    pseudo[9]  = (uint8_t)NET_IP_PROTO_TCP;
    net_wr16(pseudo + 10, (uint16_t)tcp_len);

    sum = net_checksum_add(pseudo, sizeof pseudo, 0u);
    sum = net_checksum_add(tcp, tcp_len, sum);
    return net_checksum_finish(sum);
}

static uint16_t tcp_window(const struct tcp_conn *c)
{
    const uint32_t used = c->rx_head - c->rx_tail;
    uint32_t free_sz = (used < TCP_RXBUF) ? (TCP_RXBUF - used) : 0u;
    if (free_sz > 0xFFFFu)
        free_sz = 0xFFFFu;
    return (uint16_t)free_sz;
}

/* 组一个 TCP 段进 buf, 返回总长度。payload 可为 NULL。 */
static size_t tcp_build(uint8_t *buf, uint32_t src_ip, uint32_t dst_ip,
                        uint16_t sport, uint16_t dport,
                        uint32_t seq, uint32_t ack, uint8_t flags,
                        uint16_t window, const void *payload, size_t plen)
{
    struct net_tcp_hdr *h = (struct net_tcp_hdr *)buf;

    memset(h, 0, sizeof *h);
    net_wr16((uint8_t *)&h->sport, sport);
    net_wr16((uint8_t *)&h->dport, dport);
    net_wr32((uint8_t *)&h->seq, seq);
    net_wr32((uint8_t *)&h->ack, ack);
    h->doff = (uint8_t)(5u << 4);        /* 20 字节首部 */
    h->flags = flags;
    net_wr16((uint8_t *)&h->window, window);
    net_wr16((uint8_t *)&h->checksum, 0u);

    if (payload != NULL && plen != 0u)
        memcpy(buf + 20u, payload, plen);

    net_wr16((uint8_t *)&h->checksum,
             tcp_csum(buf, 20u + plen, src_ip, dst_ip));
    return 20u + plen;
}

/* 发一个"需要重传"的段 (SYN / 数据 / FIN): 存进 txseg 并启动 RTO。 */
static int tcp_emit_stored(struct tcp_conn *c, uint8_t flags,
                           const void *payload, size_t plen)
{
    c->txseg_len = (uint16_t)tcp_build(c->txseg, net_local_ip(), c->rip,
                                       c->lport, c->rport,
                                       c->snd_nxt, c->rcv_nxt, flags,
                                       tcp_window(c), payload, plen);
    const int rc = net_ip_output(c->rip, NET_IP_PROTO_TCP, c->txseg, c->txseg_len);
    if (rc != BANIX_OK) {
        c->tx_pending = false;
        return rc;
    }
    c->tx_pending  = true;
    c->tx_deadline = timer_ms() + ((flags & NET_TCP_SYN) ? TCP_SYN_RTO_MS : TCP_RTO_MS);
    return BANIX_OK;
}

/* 发一个纯 ACK (或不带数据的控制段), 用给定 MAC 直发, 不触发重传。 */
static void tcp_emit_ack_mac(struct tcp_conn *c, const uint8_t mac[NET_ETH_ALEN],
                             uint8_t flags)
{
    uint8_t buf[20];
    const size_t n = tcp_build(buf, net_local_ip(), c->rip, c->lport, c->rport,
                               c->snd_nxt, c->rcv_nxt, flags, tcp_window(c),
                               NULL, 0u);
    (void)net_ip_output_mac(mac, c->rip, NET_IP_PROTO_TCP, buf, n);
}

/* 应用层消费了接收缓冲后, 补一个 window-update ACK (走 ARP, 此时缓存已就绪)。 */
static void tcp_send_window_update(struct tcp_conn *c)
{
    uint8_t buf[20];
    const size_t n = tcp_build(buf, net_local_ip(), c->rip, c->lport, c->rport,
                               c->snd_nxt, c->rcv_nxt, NET_TCP_ACK, tcp_window(c),
                               NULL, 0u);
    (void)net_ip_output(c->rip, NET_IP_PROTO_TCP, buf, n);
}

/* ------------------------------- 接收 ------------------------------- */

static void tcp_free(struct tcp_conn *c)
{
    c->used = false;
}

void net_tcp_input(const uint8_t src_mac[NET_ETH_ALEN], uint32_t src_ip,
                   uint32_t dst_ip, const uint8_t *pkt, size_t len)
{
    (void)dst_ip;

    if (len < 20u)
        return;

    if (tcp_csum(pkt, len, src_ip, net_local_ip()) != 0u)
        return;

    const struct net_tcp_hdr *h = (const struct net_tcp_hdr *)pkt;
    const uint16_t sport = net_rd16((const uint8_t *)&h->sport);
    const uint16_t dport = net_rd16((const uint8_t *)&h->dport);
    const uint32_t seq   = net_rd32((const uint8_t *)&h->seq);
    const uint32_t ack   = net_rd32((const uint8_t *)&h->ack);
    const uint8_t  flags = h->flags;
    const size_t   doff  = (size_t)(h->doff >> 4) * 4u;

    if (doff < 20u || doff > len)
        return;

    struct tcp_conn *c = NULL;
    for (unsigned i = 0; i < TCP_CONN_MAX; i++) {
        struct tcp_conn *t = &g_conns[i];
        if (t->used && t->lport == dport && t->rport == sport && t->rip == src_ip) {
            c = t;
            break;
        }
    }
    if (c == NULL)
        return;                          /* 没有这个连接: 忽略 (客户端没有监听) */

    if (flags & NET_TCP_RST) {
        c->err   = (c->state == TC_SYN_SENT) ? BANIX_ECONNREFUSED : BANIX_ECONNRESET;
        tcp_free(c);
        return;
    }

    const uint8_t *pl = pkt + doff;
    const size_t   plen = len - doff;

    if (c->state == TC_SYN_SENT) {
        if ((flags & (NET_TCP_SYN | NET_TCP_ACK)) == (NET_TCP_SYN | NET_TCP_ACK) &&
            ack == c->snd_nxt) {
            c->iss     = ack;
            c->rcv_nxt = seq + 1u;
            c->snd_una = ack;
            c->tx_pending = false;
            c->state   = TC_ESTABLISHED;
            tcp_emit_ack_mac(c, src_mac, NET_TCP_ACK);
        }
        return;
    }

    /* ACK: 推进 snd_una */
    if (flags & NET_TCP_ACK) {
        if (!seq_lt(ack, c->snd_una) && seq_le(ack, c->snd_nxt)) {
            c->snd_una = ack;
            if (c->snd_una == c->snd_nxt)
                c->tx_pending = false;
        }
    }

    /* 载荷 */
    if (plen != 0u) {
        if (seq == c->rcv_nxt) {
            if ((c->rx_head - c->rx_tail + plen) <= TCP_RXBUF) {
                for (size_t i = 0; i < plen; i++)
                    c->rx[(c->rx_head + i) % TCP_RXBUF] = pl[i];
                c->rx_head += (uint32_t)plen;
                c->rcv_nxt  += (uint32_t)plen;
            }
        }
        /* 无论是否接受, 都回一个 ACK (重复/丢失靠对端重传) */
        tcp_emit_ack_mac(c, src_mac, NET_TCP_ACK);
    }

    /* FIN */
    if (flags & NET_TCP_FIN) {
        const uint32_t fin_seq = seq + (uint32_t)plen;
        if (fin_seq == c->rcv_nxt) {
            c->rcv_nxt++;
            c->peer_fin = true;
            tcp_emit_ack_mac(c, src_mac, NET_TCP_ACK);

            if (c->state == TC_ESTABLISHED)
                c->state = TC_CLOSE_WAIT;
            else if (c->state == TC_FIN_WAIT_1)
                c->state = TC_CLOSING;
            else if (c->state == TC_FIN_WAIT_2)
                c->state = TC_TIME_WAIT;
        } else if (seq_le(fin_seq, c->rcv_nxt)) {
            tcp_emit_ack_mac(c, src_mac, NET_TCP_ACK);   /* 重复 FIN */
        }
    }

    /* 我方 FIN 被确认 */
    if (c->state == TC_FIN_WAIT_1 && !c->tx_pending)
        c->state = TC_FIN_WAIT_2;

    /* 双方都结束: 释放 */
    if ((c->state == TC_TIME_WAIT) ||
        (c->state == TC_FIN_WAIT_2 && c->peer_fin)) {
        tcp_free(c);
    }
}

/* ------------------------------- 周期 ------------------------------- */

/* ------------------------------- socket 层查询 ------------------------------- */

uint16_t net_tcp_local_port(int handle)
{
    struct tcp_conn *c = conn_of(handle);
    return (c != NULL) ? c->lport : 0u;
}

/* 纯判定: 有数据、对端已 FIN、连接已断 (EOF/RST) 都算"可读"。 */
bool net_tcp_readable(int handle)
{
    struct tcp_conn *c = conn_of(handle);
    if (c == NULL)
        return true;                     /* 句柄已无效: 读会立刻返回 EOF/错误 */
    return (c->rx_head != c->rx_tail) || c->peer_fin || c->err != 0;
}

void net_tcp_tick(void)
{
    const uint64_t now = timer_ms();

    for (unsigned i = 0; i < TCP_CONN_MAX; i++) {
        struct tcp_conn *c = &g_conns[i];
        if (!c->used)
            continue;

        if (c->tx_pending && now >= c->tx_deadline) {
            (void)net_ip_output(c->rip, NET_IP_PROTO_TCP, c->txseg, c->txseg_len);
            c->tx_deadline = now + TCP_RTO_MS;
        }

        /* TIME_WAIT / 收尾过久: 兜底释放, 免得槽位泄漏 */
        if ((c->state == TC_TIME_WAIT || c->state == TC_CLOSING) && c->tx_pending == false)
            tcp_free(c);
    }
}

/* ------------------------------- 连接管理 ------------------------------- */

static uint16_t alloc_port(void)
{
    for (unsigned tries = 0; tries < 65536u; tries++) {
        uint16_t p = g_eph++;
        if (g_eph < 49152u)
            g_eph = 49152u;

        bool taken = false;
        for (unsigned j = 0; j < TCP_CONN_MAX; j++) {
            if (g_conns[j].used && g_conns[j].lport == p) {
                taken = true;
                break;
            }
        }
        if (!taken)
            return p;
    }
    return 0u;
}

int net_tcp_connect(uint32_t dst_ip, uint16_t dst_port, uint32_t timeout_ms)
{
    if (!net_ready())
        return BANIX_ENOENT;
    if (dst_port == 0u)
        return BANIX_EINVAL;

    int idx = -1;
    for (unsigned i = 0; i < TCP_CONN_MAX; i++) {
        if (!g_conns[i].used) {
            idx = (int)i;
            break;
        }
    }
    if (idx < 0)
        return BANIX_ENOSPC;

    const uint16_t lport = alloc_port();
    if (lport == 0u)
        return BANIX_EADDRINUSE;

    struct tcp_conn *c = &g_conns[idx];
    memset(c, 0, sizeof *c);
    c->used  = true;
    c->state = TC_SYN_SENT;
    c->rip   = dst_ip;
    c->rport = dst_port;
    c->lport = lport;

    static uint32_t seed;
    c->iss = (uint32_t)(timer_ms() * 2654435761u) ^ (seed += 0x9E3779B9u);
    c->snd_una = c->iss;
    c->snd_nxt = c->iss;
    c->rcv_nxt = 0u;

    int rc = tcp_emit_stored(c, NET_TCP_SYN, NULL, 0u);
    if (rc != BANIX_OK) {
        tcp_free(c);
        return rc;
    }
    c->snd_nxt++;                        /* SYN 占一个序号 */

    const uint64_t deadline = timer_ms() + timeout_ms;

    while (timer_ms() < deadline) {
        net_poll((unsigned)(timer_ms() & 0x3FFu));

        if (c->err != 0) {
            rc = c->err;
            tcp_free(c);
            return rc;
        }
        if (c->state == TC_ESTABLISHED) {
            c->tx_pending = false;
            return idx + 1;
        }
    }

    tcp_free(c);
    return BANIX_ETIMEDOUT;
}

int net_tcp_send(int handle, const void *data, size_t len)
{
    struct tcp_conn *c = conn_of(handle);
    if (c == NULL)
        return BANIX_EBADF;
    if (c->state != TC_ESTABLISHED)
        return BANIX_ENOTCONN;
    if (data == NULL && len != 0u)
        return BANIX_EINVAL;

    const uint8_t *p = (const uint8_t *)data;

    while (len != 0u) {
        size_t chunk = (len > TCP_MSS) ? TCP_MSS : len;

        const int rc = tcp_emit_stored(c, NET_TCP_PSH | NET_TCP_ACK, p, chunk);
        if (rc != BANIX_OK)
            return rc;
        c->snd_nxt += (uint32_t)chunk;

        /* 等这一个段被确认 */
        while (c->snd_una != c->snd_nxt) {
            net_poll((unsigned)(timer_ms() & 0x3FFu));

            if (c->err != 0)
                return c->err;
            if (!c->used)
                return BANIX_ECONNRESET;
            if (!c->tx_pending) {
                /* 被对方 ACK 推进; 若还没到 snd_nxt 说明是部分确认, 继续等 */
            }
            if (c->tx_deadline + 8u * TCP_RTO_MS < timer_ms())
                return BANIX_ETIMEDOUT;
        }

        p   += chunk;
        len -= chunk;
    }

    return BANIX_OK;
}

int net_tcp_recv(int handle, void *buf, size_t len, uint32_t timeout_ms)
{
    struct tcp_conn *c = conn_of(handle);
    if (c == NULL)
        return BANIX_EBADF;
    if (buf == NULL || len == 0u)
        return BANIX_EINVAL;

    const uint64_t deadline = timer_ms() + timeout_ms;

    /*
     * 与 net_udp_recv 同一个修正: **先查状态/队列, 再谈超时**。
     * timeout_ms==0 (非阻塞) 时旧写法一次循环都不进, 已到的数据也读不到 ——
     * Python 的 settimeout()/glibc 的 poll-then-recv 都会走这条非阻塞路径。
     */
    for (;;) {
        if (c->err != 0)
            return c->err;
        if (!c->used)
            return BANIX_ECONNRESET;

        const uint32_t avail = c->rx_head - c->rx_tail;
        if (avail != 0u) {
            size_t n = (avail < len) ? avail : len;
            for (size_t i = 0; i < n; i++)
                ((uint8_t *)buf)[i] = c->rx[(c->rx_tail + i) % TCP_RXBUF];
            c->rx_tail += (uint32_t)n;

            /* 窗口释放够了就补一个 window update */
            if ((TCP_RXBUF - (c->rx_head - c->rx_tail)) > (TCP_RXBUF / 2u))
                tcp_send_window_update(c);
            return (int)n;
        }
        if (c->peer_fin)
            return 0;                    /* EOF */

        if (timer_ms() >= deadline)
            break;

        net_poll((unsigned)(timer_ms() & 0x3FFu));
    }

    return BANIX_ETIMEDOUT;
}

void net_tcp_close(int handle)
{
    struct tcp_conn *c = conn_of(handle);
    if (c == NULL)
        return;

    if (c->state == TC_ESTABLISHED || c->state == TC_CLOSE_WAIT) {
        if (tcp_emit_stored(c, NET_TCP_FIN | NET_TCP_ACK, NULL, 0u) == BANIX_OK) {
            c->snd_nxt++;
            c->state = (c->state == TC_ESTABLISHED) ? TC_FIN_WAIT_1 : TC_TIME_WAIT;
        } else {
            tcp_free(c);
            return;
        }
    }

    /* 不等对端: 给 tick / input 一点机会收尾; 调用方通常不再用这个 handle */
    if (c->state == TC_TIME_WAIT)
        tcp_free(c);
}
