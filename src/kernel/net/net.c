/*
 * Banix — 网络核心 (阶段 9): 配置、以太收发、ARP、收包泵。
 *
 * 见 include/kernel/net/net.h 顶部的分层说明。本文件不含 IP/ICMP 语义
 * (在 ip.c 里), 也不含 TCP/UDP (后续文件)。
 */
#include <kernel/net/net.h>

#include <kernel/drivers/virtio_net.h>
#include <kernel/io.h>           /* net_poll: intr_enabled/cpu_halt */
#include <kernel/kprintf.h>
#include <kernel/kstring.h>
#include <kernel/sched.h>        /* net_poll: 等待时让出 CPU (给 QEMU 主循环跑 BH) */
#include <kernel/timer.h>

#include <banix/error.h>

/* ------------------------------------------------------------------ 状态 */

#define NET_ARP_CACHE_N 8

struct net_arp_entry {
    uint32_t ip;
    uint8_t  mac[NET_ETH_ALEN];
    int      valid;
    uint64_t ts;
};

static struct {
    int      ready;
    uint8_t  mac[NET_ETH_ALEN];
    uint32_t ip;
    uint32_t gw;
    uint32_t mask;
    uint32_t dns;

    struct net_arp_entry arp[NET_ARP_CACHE_N];

    /* 单槽 pending resolve (串行代码, 一次只解析一个地址) */
    int      pend_active;
    uint32_t pend_ip;
    int      pend_got;

    unsigned rx;
    unsigned tx;
} g_net;

/* ------------------------------------------------------------------ 计数器 */

unsigned net_rx_frames(void) { return g_net.rx; }
unsigned net_tx_frames(void) { return g_net.tx; }

/* ------------------------------------------------------------------ 校验和 */

uint32_t net_checksum_add(const void *data, size_t len, uint32_t sum)
{
    const uint8_t *p = (const uint8_t *)data;

    while (len >= 2u) {
        sum += net_rd16(p);
        p   += 2;
        len -= 2u;
    }
    if (len != 0u)
        sum += (uint32_t)p[0] << 8;

    return sum;
}

uint16_t net_checksum_finish(uint32_t sum)
{
    while ((sum >> 16) != 0u)
        sum = (sum & 0xFFFFu) + (sum >> 16);

    return (uint16_t)~sum;
}

/* ------------------------------------------------------------------ 配置 */

bool net_ready(void) { return g_net.ready; }

void net_get_mac(uint8_t mac[NET_ETH_ALEN])
{
    if (mac != NULL)
        memcpy(mac, g_net.mac, NET_ETH_ALEN);
}

uint32_t net_local_ip(void) { return g_net.ip; }
uint32_t net_gateway(void)  { return g_net.gw; }
uint32_t net_netmask(void)  { return g_net.mask; }
uint32_t net_dns(void)      { return g_net.dns; }

const char *net_ip4_str(uint32_t ip, char *buf, size_t n)
{
    if (buf == NULL || n < 16u)
        return "";
    for (size_t i = 0; i < n; i++)
        buf[i] = '\0';

    size_t   o = 0;
    uint8_t  oct[4];
    oct[0] = (uint8_t)(ip >> 24);
    oct[1] = (uint8_t)(ip >> 16);
    oct[2] = (uint8_t)(ip >> 8);
    oct[3] = (uint8_t)ip;

    for (int k = 0; k < 4; k++) {
        if (k != 0)
            buf[o++] = '.';
        if (oct[k] >= 100u) {
            buf[o++] = (char)('0' + oct[k] / 100u);
            buf[o++] = (char)('0' + (oct[k] / 10u) % 10u);
            buf[o++] = (char)('0' + oct[k] % 10u);
        } else if (oct[k] >= 10u) {
            buf[o++] = (char)('0' + oct[k] / 10u);
            buf[o++] = (char)('0' + oct[k] % 10u);
        } else {
            buf[o++] = (char)('0' + oct[k]);
        }
    }
    buf[o] = '\0';
    return buf;
}

int net_init(void)
{
    if (!virtio_net_ready())
        return BANIX_ENOENT;

    virtio_net_get_mac(g_net.mac);

    if (!g_net.ready) {
        g_net.ip   = NET_DEFAULT_IP;
        g_net.gw   = NET_DEFAULT_GW;
        g_net.mask = NET_DEFAULT_MASK;
        g_net.dns  = NET_DEFAULT_DNS;
        memset(g_net.arp, 0, sizeof g_net.arp);
        g_net.ready = 1;

        char ipb[16];
        char gwb[16];
        kprintf("[net] link up ip=%s gw=%s (static, qemu user-net)\n",
                net_ip4_str(g_net.ip, ipb, sizeof ipb),
                net_ip4_str(g_net.gw, gwb, sizeof gwb));
    }

    return BANIX_OK;
}

/* ------------------------------------------------------------------ ARP */

static void arp_cache_put(uint32_t ip, const uint8_t mac[NET_ETH_ALEN])
{
    int victim = -1;

    for (int i = 0; i < NET_ARP_CACHE_N; i++) {
        if (g_net.arp[i].valid && g_net.arp[i].ip == ip) {
            victim = i;
            break;
        }
    }
    if (victim < 0) {
        for (int i = 0; i < NET_ARP_CACHE_N; i++) {
            if (!g_net.arp[i].valid) {
                victim = i;
                break;
            }
        }
    }
    if (victim < 0) {
        victim = 0;
        for (int i = 1; i < NET_ARP_CACHE_N; i++) {
            if (g_net.arp[i].ts < g_net.arp[victim].ts)
                victim = i;
        }
    }

    g_net.arp[victim].ip    = ip;
    memcpy(g_net.arp[victim].mac, mac, NET_ETH_ALEN);
    g_net.arp[victim].valid = 1;
    g_net.arp[victim].ts    = timer_ms();
}

bool net_arp_lookup(uint32_t ip, uint8_t mac_out[NET_ETH_ALEN])
{
    for (int i = 0; i < NET_ARP_CACHE_N; i++) {
        if (g_net.arp[i].valid && g_net.arp[i].ip == ip) {
            if (mac_out != NULL)
                memcpy(mac_out, g_net.arp[i].mac, NET_ETH_ALEN);
            return true;
        }
    }
    return false;
}

static void arp_send_request(uint32_t ip)
{
    struct net_arp_hdr a;
    static const uint8_t bcast[NET_ETH_ALEN] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };

    memset(&a, 0, sizeof a);
    net_wr16((uint8_t *)&a.htype, 1u);
    net_wr16((uint8_t *)&a.ptype, NET_ETH_TYPE_IPV4);
    a.hlen = NET_ETH_ALEN;
    a.plen = 4u;
    net_wr16((uint8_t *)&a.op, 1u);
    memcpy(a.sha, g_net.mac, NET_ETH_ALEN);
    net_wr32(a.spa, g_net.ip);
    net_wr32(a.tpa, ip);

    (void)net_eth_output(bcast, NET_ETH_TYPE_ARP, &a, sizeof a);
}

static void arp_input(const uint8_t *p, size_t len)
{
    if (len < sizeof(struct net_arp_hdr))
        return;

    struct net_arp_hdr a;
    memcpy(&a, p, sizeof a);

    if (net_rd16((const uint8_t *)&a.htype) != 1u ||
        net_rd16((const uint8_t *)&a.ptype) != NET_ETH_TYPE_IPV4 ||
        a.hlen != NET_ETH_ALEN || a.plen != 4u)
        return;

    const uint32_t spa = net_rd32(a.spa);
    const uint32_t tpa = net_rd32(a.tpa);
    const uint16_t op  = net_rd16((const uint8_t *)&a.op);

    if (op == 1u || op == 2u)
        arp_cache_put(spa, a.sha);

    if (op == 2u) {
        if (g_net.pend_active && spa == g_net.pend_ip)
            g_net.pend_got = 1;
        return;
    }

    if (op == 1u && tpa == g_net.ip) {
        /* 有人问我们的 MAC: 直接回 (不查路由) */
        struct net_arp_hdr r;
        memset(&r, 0, sizeof r);
        net_wr16((uint8_t *)&r.htype, 1u);
        net_wr16((uint8_t *)&r.ptype, NET_ETH_TYPE_IPV4);
        r.hlen = NET_ETH_ALEN;
        r.plen = 4u;
        net_wr16((uint8_t *)&r.op, 2u);
        memcpy(r.sha, g_net.mac, NET_ETH_ALEN);
        net_wr32(r.spa, g_net.ip);
        memcpy(r.tha, a.sha, NET_ETH_ALEN);
        net_wr32(r.tpa, spa);
        (void)net_eth_output(a.sha, NET_ETH_TYPE_ARP, &r, sizeof r);
    }
}

int net_arp_resolve(uint32_t ip, uint8_t mac_out[NET_ETH_ALEN], uint32_t timeout_ms)
{
    if (net_arp_lookup(ip, mac_out))
        return BANIX_OK;
    if (!g_net.ready)
        return BANIX_ENOENT;
    if (timeout_ms == 0u)
        return BANIX_ETIMEDOUT;

    g_net.pend_active = 1;
    g_net.pend_ip     = ip;
    g_net.pend_got    = 0;

    arp_send_request(ip);

    const uint64_t start    = timer_ms();
    const uint64_t deadline = start + timeout_ms;
    uint64_t       resend   = start + 1000u;
    unsigned       spin     = 0u;

    while (timer_ms() < deadline) {
        net_poll(spin++);

        if (g_net.pend_got && net_arp_lookup(ip, mac_out)) {
            g_net.pend_active = 0;
            return BANIX_OK;
        }
        if (timer_ms() >= resend) {
            arp_send_request(ip);
            resend += 1000u;
        }
    }

    g_net.pend_active = 0;
    return BANIX_ETIMEDOUT;
}

/* ------------------------------------------------------------------ 以太收发 */

int net_eth_output(const uint8_t dst[NET_ETH_ALEN], uint16_t ethertype,
                   const void *payload, size_t len)
{
    if (!g_net.ready)
        return BANIX_ENOENT;
    if (dst == NULL || (payload == NULL && len != 0u))
        return BANIX_EINVAL;
    if (len > NET_ETH_MTU)
        return BANIX_EMSGSIZE;

    uint8_t frame[NET_ETH_FRAME_MAX];
    memcpy(frame, dst, NET_ETH_ALEN);
    memcpy(frame + NET_ETH_ALEN, g_net.mac, NET_ETH_ALEN);
    net_wr16(frame + 12, ethertype);
    if (len != 0u)
        memcpy(frame + NET_ETH_HDR_LEN, payload, len);

    const int rc = virtio_net_send(frame, NET_ETH_HDR_LEN + len);
    if (rc == BANIX_OK)
        g_net.tx++;
    return rc;
}

static void eth_input(const uint8_t *frame, size_t len)
{
    if (len < NET_ETH_HDR_LEN)
        return;

    const uint16_t et = net_rd16(frame + 12);

    if (et == NET_ETH_TYPE_ARP)
        arp_input(frame + NET_ETH_HDR_LEN, len - NET_ETH_HDR_LEN);
    else if (et == NET_ETH_TYPE_IPV4)
        net_ip_input(frame + NET_ETH_ALEN, frame + NET_ETH_HDR_LEN,
                     len - NET_ETH_HDR_LEN);
    /* 其它 ethertype 静默丢弃 */
}

/* ------------------------------------------------------------------ 收包泵 */

void net_service(void)
{
    if (!g_net.ready)
        return;

    uint8_t frame[NET_ETH_FRAME_MAX];

    /* 每轮最多处理 64 帧: 防止对端狂发时把调用方永久卡在这里 */
    for (int i = 0; i < 64; i++) {
        const int n = virtio_net_recv(frame, sizeof frame);

        if (n <= 0)
            break;
        g_net.rx++;
        eth_input(frame, (size_t)n);
    }

    net_tcp_tick();      /* 重传超时 / 连接收尾 */
}

void net_poll(unsigned spin)
{
    net_service();

    /* 每 1024 轮让出一次 CPU: 没有别的可运行线程时调度器切到 idle, idle 开中断
       HLT, QEMU 主循环得以上来跑 virtio 的 RX/TX bottom-half。见 net.h 的说明。 */
    if ((spin & 0x3FFu) == 0x3FFu) {
        if (sched_thread_count() > 1u)
            sched_yield();
        /* sched_yield 在"只有自己就绪"时不会真的停 CPU, 这里显式 HLT 一次,
           保证 QEMU 主循环跑设备 BH (与驱动 vn_relax 同理)。中断关着时不能 hlt。 */
        if (intr_enabled())
            cpu_halt();
    }
}
