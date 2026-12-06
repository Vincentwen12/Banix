/*
 * Banix — DNS 解析器 (阶段 9, 第 2 层)。
 *
 * 只做"发一个 A 查询、解析应答里的第一个 A 记录"这一个动作 —— 这正是能上网的
 * 程序 (wget/pip) 最先需要的东西。不做缓存、不做 CNAME 链 (应答里的 CNAME 会被
 * 跳过; 真正的解析结果通常在同一应答里以 A 记录给出)。
 *
 * 线格式全大端; 服务器是静态配置的 net_dns() (QEMU user-net 的 10.0.2.3,
 * 它会把查询转发给宿主的 DNS)。UDP 层的收发由 udp.c 提供。
 */
#include <kernel/net/net.h>

#include <kernel/kstring.h>
#include <kernel/timer.h>

#include <banix/error.h>

#define DNS_SERVER_PORT 53u

/* 名字压缩指针 (高两位 11) —— 只跳过, 不跟随 (我们不解析应答里的名字)。 */
static bool dns_skip_name(const uint8_t *p, size_t len, size_t *off)
{
    size_t o = *off;

    for (int guard = 0; guard < 128; guard++) {
        if (o >= len)
            return false;

        const uint8_t c = p[o];

        if (c == 0u) {                   /* 根标签: 名字结束 */
            *off = o + 1u;
            return true;
        }
        if ((c & 0xC0u) == 0xC0u) {      /* 压缩指针: 两字节 */
            if (o + 1u >= len)
                return false;
            *off = o + 2u;
            return true;
        }
        o += 1u + (size_t)c;             /* 跳过这个标签 */
    }
    return false;
}

static int dns_build_query(const char *name, uint16_t id, uint8_t *buf, size_t cap,
                           size_t *out_len)
{
    size_t o = 0;

    if (cap < 12u)
        return BANIX_EMSGSIZE;

    net_wr16(buf + 0, id);
    net_wr16(buf + 2, 0x0100u);          /* RD=1 (需要递归) */
    net_wr16(buf + 4, 1u);               /* qdcount */
    net_wr16(buf + 6, 0u);               /* ancount */
    net_wr16(buf + 8, 0u);               /* nscount */
    net_wr16(buf + 10, 0u);              /* arcount */
    o = 12u;

    /* QNAME: "a.b.c" -> 1'a' 1'b' 1'c' 0 */
    const char *s = name;
    while (*s != '\0') {
        const char *dot = s;

        while (*dot != '\0' && *dot != '.')
            dot++;
        const size_t lab = (size_t)(dot - s);
        if (lab == 0u || lab > 63u)
            return BANIX_EINVAL;
        if (o + 1u + lab >= cap)
            return BANIX_EMSGSIZE;

        buf[o++] = (uint8_t)lab;
        memcpy(buf + o, s, lab);
        o += lab;

        if (*dot == '\0')
            break;
        s = dot + 1;
    }
    if (o + 1u + 4u > cap)
        return BANIX_EMSGSIZE;

    buf[o++] = 0u;                       /* 根标签 */
    net_wr16(buf + o, 1u);               /* QTYPE = A */
    o += 2;
    net_wr16(buf + o, 1u);               /* QCLASS = IN */
    o += 2;

    *out_len = o;
    return BANIX_OK;
}

int net_dns_query(const char *name, uint32_t timeout_ms, uint32_t *ip_out)
{
    if (name == NULL || ip_out == NULL || name[0] == '\0')
        return BANIX_EINVAL;

    static uint16_t s_id;
    s_id = (uint16_t)(s_id + 1u);
    if (s_id == 0u)
        s_id = 1u;
    const uint16_t id = s_id;

    uint16_t lport = 0u;
    const int h = net_udp_open(0u, &lport);
    if (h < 0)
        return h;

    uint8_t  q[256];
    size_t   qlen = 0u;
    const int brc = dns_build_query(name, id, q, sizeof q, &qlen);
    if (brc != BANIX_OK) {
        net_udp_close(h);
        return brc;
    }

    const int src = net_udp_send(h, net_dns(), DNS_SERVER_PORT, q, qlen);
    if (src != BANIX_OK) {
        net_udp_close(h);
        return src;
    }

    const uint64_t deadline = timer_ms() + timeout_ms;
    unsigned       spin     = 0u;
    int            rc       = BANIX_ETIMEDOUT;

    while (timer_ms() < deadline) {
        uint8_t  resp[NET_UDP_DGRAM_MAX];
        uint32_t rip = 0;
        uint16_t rport = 0;

        const int n = net_udp_recv(h, &rip, &rport, resp, sizeof resp, 1u);
        if (n == BANIX_ETIMEDOUT) {
            /* 这一小轮没报就继续等 (net_udp_recv 内部已经 net_poll 过) */
            net_poll(spin++);
            continue;
        }
        if (n < 0) {
            rc = n;
            break;
        }
        if ((size_t)n < 12u)
            continue;
        if (rip != net_dns() || rport != DNS_SERVER_PORT)
            continue;

        const uint16_t rid = net_rd16(resp + 0);
        const uint16_t flags = net_rd16(resp + 2);
        if (rid != id)
            continue;                    /* 不是我们的查询, 丢掉 */
        if ((flags & 0x8000u) == 0u)
            continue;                    /* 不是应答 */
        if ((flags & 0x000Fu) != 0u) {   /* RCODE != 0 */
            rc = BANIX_ENOENT;
            break;
        }

        const uint16_t qd = net_rd16(resp + 4);
        const uint16_t an = net_rd16(resp + 6);
        size_t         o  = 12u;

        /* 跳过问题区 */
        for (uint16_t i = 0; i < qd; i++) {
            if (!dns_skip_name(resp, (size_t)n, &o))
                break;
            o += 4u;                     /* QTYPE + QCLASS */
        }

        rc = BANIX_ENOENT;
        for (uint16_t i = 0; i < an && o + 10u <= (size_t)n; i++) {
            if (!dns_skip_name(resp, (size_t)n, &o))
                break;
            if (o + 10u > (size_t)n)
                break;

            const uint16_t type = net_rd16(resp + o);
            const uint16_t cls  = net_rd16(resp + o + 2);
            const uint16_t rdlen = net_rd16(resp + o + 8);
            o += 10u;

            if (o + (size_t)rdlen > (size_t)n)
                break;

            if (type == 1u && cls == 1u && rdlen == 4u) {
                *ip_out = net_rd32(resp + o);
                rc = BANIX_OK;
                break;
            }
            o += rdlen;
        }
        break;
    }

    net_udp_close(h);
    return rc;
}
