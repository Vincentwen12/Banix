/*
 * Banix — IPv4 + ICMP (阶段 9)。
 *
 * 只做 IPv4 无分片 (`frag offset == 0`), 首部 20 字节无选项。ICMP 只做 echo
 * (request/reply) 与 dest-unreachable 上报 (给 TCP/UDP 连接失败一个原因)。
 * 校验和一律 RFC 1071; IP 首部校验独立于载荷。
 */
#include <kernel/net/net.h>

#include <kernel/kprintf.h>
#include <kernel/kstring.h>
#include <kernel/timer.h>

#include <banix/error.h>

/* ------------------------------------------------------------------ 状态 */

static uint16_t g_ip_id;      /* IPv4 分片标识, 每发一包 ++ */
static uint16_t g_icmp_id;    /* echo id, 每次 ping ++ */

static struct {
    int      active;
    uint16_t id;
    uint16_t seq;
    int      got;
    int      unreach;
    unsigned rtt_ms;
    uint64_t sent_ms;
} g_ping;

/* ------------------------------------------------------------------ IPv4 发送 */

int net_ip_output_mac(const uint8_t mac[NET_ETH_ALEN], uint32_t dst,
                      uint8_t proto, const void *payload, size_t len)
{
    if (!net_ready())
        return BANIX_ENOENT;
    if (len > NET_ETH_MTU - NET_IPV4_HDR_LEN)
        return BANIX_EMSGSIZE;
    if (payload == NULL && len != 0u)
        return BANIX_EINVAL;

    uint8_t pkt[NET_ETH_MTU];
    struct net_ipv4_hdr *h = (struct net_ipv4_hdr *)pkt;

    memset(h, 0, NET_IPV4_HDR_LEN);
    h->ver_ihl = 0x45u;                       /* v4, IHL=5 (20 字节) */
    net_wr16((uint8_t *)&h->total_len, (uint16_t)(NET_IPV4_HDR_LEN + len));

    g_ip_id++;
    net_wr16((uint8_t *)&h->id, g_ip_id);
    net_wr16((uint8_t *)&h->frag_flags, 0x4000u);   /* DF, offset 0 */
    h->ttl   = 64u;
    h->proto = proto;
    net_wr32(h->src, net_local_ip());
    net_wr32(h->dst, dst);
    net_wr16((uint8_t *)&h->checksum, net_checksum(h, NET_IPV4_HDR_LEN));

    if (len != 0u)
        memcpy(pkt + NET_IPV4_HDR_LEN, payload, len);

    return net_eth_output(mac, NET_ETH_TYPE_IPV4, pkt, NET_IPV4_HDR_LEN + len);
}

int net_ip_output(uint32_t dst, uint8_t proto, const void *payload, size_t len)
{
    /* 同网段直发, 否则经网关 */
    const uint32_t mask = net_netmask();
    uint32_t       hop  = dst;

    if ((dst & mask) != (net_local_ip() & mask))
        hop = net_gateway();

    uint8_t   mac[NET_ETH_ALEN];
    const int rc = net_arp_resolve(hop, mac, 3000u);

    if (rc != BANIX_OK)
        return rc;

    return net_ip_output_mac(mac, dst, proto, payload, len);
}

/* ------------------------------------------------------------------ ICMP */

static void icmp_echo_reply_to(const uint8_t src_mac[NET_ETH_ALEN], uint32_t src,
                               const uint8_t *req, size_t len)
{
    /* 请求的 ICMP 校验和不能直接复用 (type 变了), 复制一份改 type 后重算 */
    if (len > NET_ETH_MTU - NET_IPV4_HDR_LEN)
        return;

    uint8_t buf[NET_ETH_MTU - NET_IPV4_HDR_LEN];

    memcpy(buf, req, len);
    buf[0] = NET_ICMP_ECHO_REPLY;
    buf[1] = 0u;
    net_wr16(buf + 2, 0u);
    net_wr16(buf + 2, net_checksum(buf, len));

    (void)net_ip_output_mac(src_mac, src, NET_IP_PROTO_ICMP, buf, len);
}

static void icmp_input(const uint8_t src_mac[NET_ETH_ALEN], uint32_t src,
                       const uint8_t *p, size_t len)
{
    if (len < sizeof(struct net_icmp_hdr))
        return;
    if (net_checksum(p, len) != 0u)          /* 覆盖 ICMP 首部 + 数据 */
        return;

    const struct net_icmp_hdr *h = (const struct net_icmp_hdr *)p;
    const uint16_t id  = net_rd16((const uint8_t *)&h->id);
    const uint16_t seq = net_rd16((const uint8_t *)&h->seq);

    if (h->type == NET_ICMP_ECHO_REPLY) {
        if (g_ping.active && id == g_ping.id && seq == g_ping.seq) {
            g_ping.got    = 1;
            g_ping.rtt_ms = (unsigned)(timer_ms() - g_ping.sent_ms);
        }
    } else if (h->type == NET_ICMP_ECHO_REQUEST) {
        icmp_echo_reply_to(src_mac, src, p, len);
    } else if (h->type == NET_ICMP_DEST_UNREACH) {
        if (g_ping.active)
            g_ping.unreach = 1;
    }
}

int net_icmp_ping(uint32_t ip, uint32_t timeout_ms, unsigned *rtt_ms)
{
    if (!net_ready())
        return BANIX_ENOENT;

    uint8_t buf[sizeof(struct net_icmp_hdr) + 32u];
    struct net_icmp_hdr *h = (struct net_icmp_hdr *)buf;

    memset(buf, 0, sizeof buf);
    g_icmp_id++;
    if (g_icmp_id == 0u)
        g_icmp_id = 1u;
    static uint16_t seq;
    seq++;

    h->type = NET_ICMP_ECHO_REQUEST;
    h->code = 0u;
    net_wr16((uint8_t *)&h->id, g_icmp_id);
    net_wr16((uint8_t *)&h->seq, seq);
    for (size_t i = sizeof(struct net_icmp_hdr); i < sizeof buf; i++)
        buf[i] = (uint8_t)('a' + (i % 26u));
    net_wr16((uint8_t *)&h->checksum, net_checksum(buf, sizeof buf));

    g_ping.active  = 1;
    g_ping.id      = g_icmp_id;
    g_ping.seq     = seq;
    g_ping.got     = 0;
    g_ping.unreach = 0;
    g_ping.rtt_ms  = 0u;

    int rc = net_ip_output(ip, NET_IP_PROTO_ICMP, buf, sizeof buf);

    if (rc != BANIX_OK) {
        g_ping.active = 0;
        return rc;
    }

    g_ping.sent_ms = timer_ms();
    const uint64_t deadline = g_ping.sent_ms + timeout_ms;
    unsigned       spin     = 0u;

    while (timer_ms() < deadline) {
        net_poll(spin++);

        if (g_ping.got) {
            g_ping.active = 0;
            if (rtt_ms != NULL)
                *rtt_ms = g_ping.rtt_ms;
            return BANIX_OK;
        }
        if (g_ping.unreach) {
            g_ping.active = 0;
            return BANIX_ENETUNREACH;
        }
    }

    g_ping.active = 0;
    return BANIX_ETIMEDOUT;
}

/* ------------------------------------------------------------------ IPv4 接收 */

void net_ip_input(const uint8_t src_mac[NET_ETH_ALEN], const uint8_t *pkt, size_t len)
{
    if (len < NET_IPV4_HDR_LEN)
        return;

    const struct net_ipv4_hdr *h = (const struct net_ipv4_hdr *)pkt;

    if ((h->ver_ihl >> 4) != 4u)
        return;

    const uint32_t ihl = (uint32_t)(h->ver_ihl & 0x0Fu) * 4u;

    if (ihl < NET_IPV4_HDR_LEN || ihl > len)
        return;

    const uint16_t total = net_rd16((const uint8_t *)&h->total_len);

    if (total < ihl || total > len)
        return;
    if (net_checksum(pkt, ihl) != 0u)
        return;
    if ((net_rd16((const uint8_t *)&h->frag_flags) & 0x1FFFu) != 0u)
        return;                                       /* 不分片 */

    const uint32_t src = net_rd32(h->src);
    const uint32_t dst = net_rd32(h->dst);

    if (dst != net_local_ip() && dst != 0xFFFFFFFFu)
        return;                                       /* 不是给我们的 */

    const uint8_t *pl   = pkt + ihl;
    const size_t   plen = (size_t)total - ihl;

    if (h->proto == NET_IP_PROTO_ICMP)
        icmp_input(src_mac, src, pl, plen);
    else if (h->proto == NET_IP_PROTO_UDP)
        net_udp_input(src, dst, pl, plen);
    else if (h->proto == NET_IP_PROTO_TCP)
        net_tcp_input(src_mac, src, dst, pl, plen);
}
