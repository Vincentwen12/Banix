#ifndef BANIX_KERNEL_NET_NET_H
#define BANIX_KERNEL_NET_NET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Banix — 网络协议栈 (阶段 9)
 *
 * ============================================================================
 * 【分层与调用关系】
 *
 *   virtio_net (驱动, 阶段 6)         以太帧, 轮询
 *        ↑ virtio_net_recv / send
 *   net_service()                     **唯一的收包驱动点** (线程上下文)
 *        ↑ 被 selftest / socket 阻塞等待 调用
 *   eth_input → ARP / IPv4 → ICMP / UDP / TCP
 *   eth_output ← net_ip_output ← 上层
 *
 * 【为什么 RX 不用中断】
 *   virtio 的 TX 是**轮询等 completion**(最长 100 万次自旋), 绝不能进中断上下文;
 *   而 RX/TX 共用 g_dev 的若干字段。为了让"谁在什么上下文碰 virtqueue"这件事没有
 *   歧义, RX 也一律走线程上下文的 net_service()。代价是"用户程序不调系统调用时
 *   收不到包", 对请求/应答型协议 (HTTP) 完全够用。这与 console 的做法同源
 *   (睡一小段再重判), 不引入第二套唤醒机制。
 *
 * 【字节序约定】
 *   IP 地址用 uint32_t 表示**点分四段的数值**(a<<24 | b<<16 | c<<8 | d),
 *   也就是人写 "10.0.2.2" 时脑子里那个数; 落进报文缓冲时按大端逐字节写。
 *   端口用主机序 uint16_t, 落报文时转大端。**不要**把网络序的原始值到处传。
 *
 * 【配置】
 *   静态配置 QEMU user-mode 网络: guest 10.0.2.15/24, 网关 10.0.2.2,
 *   DNS 10.0.2.3。阶段 9 先不做 DHCP (后续层再加, 接口不改)。
 * ============================================================================
 */

/* ------------------------------- 常量 ------------------------------- */

#define NET_ETH_ALEN        6u
#define NET_ETH_HDR_LEN     14u
#define NET_ETH_MTU         1500u
#define NET_ETH_FRAME_MAX   1514u            /* MTU + 14, 不含 FCS */

#define NET_ETH_TYPE_IPV4   0x0800u
#define NET_ETH_TYPE_ARP    0x0806u

#define NET_IP_PROTO_ICMP   1u
#define NET_IP_PROTO_TCP    6u
#define NET_IP_PROTO_UDP    17u

#define NET_IPV4_HDR_LEN    20u

/* 静态配置 (QEMU user-mode networking 的固定布局) */
#define NET_CFG_IP4(a,b,c,d) ((uint32_t)(a) << 24 | (uint32_t)(b) << 16 | \
                              (uint32_t)(c) << 8  | (uint32_t)(d))
#define NET_DEFAULT_IP      NET_CFG_IP4(10, 0, 2, 15)
#define NET_DEFAULT_GW      NET_CFG_IP4(10, 0, 2, 2)
#define NET_DEFAULT_DNS     NET_CFG_IP4(10, 0, 2, 3)
#define NET_DEFAULT_MASK    NET_CFG_IP4(255, 255, 255, 0)

/* ------------------------------- 报文头 (线格式, 全大端) ------------------------------- */

struct net_eth_hdr {
    uint8_t  dst[NET_ETH_ALEN];
    uint8_t  src[NET_ETH_ALEN];
    uint16_t ethertype;                  /* 大端 */
} __attribute__((packed));

struct net_arp_hdr {
    uint16_t htype;                      /* 1 = 以太 */
    uint16_t ptype;                      /* 0x0800 */
    uint8_t  hlen;                       /* 6 */
    uint8_t  plen;                       /* 4 */
    uint16_t op;                         /* 1 = request, 2 = reply */
    uint8_t  sha[NET_ETH_ALEN];
    uint8_t  spa[4];
    uint8_t  tha[NET_ETH_ALEN];
    uint8_t  tpa[4];
} __attribute__((packed));

struct net_ipv4_hdr {
    uint8_t  ver_ihl;                    /* 高 4 位版本, 低 4 位首部长度/4 */
    uint8_t  tos;
    uint16_t total_len;                  /* 大端: 首部 + 数据 */
    uint16_t id;                         /* 大端 */
    uint16_t frag_flags;                 /* 大端 */
    uint8_t  ttl;
    uint8_t  proto;
    uint16_t checksum;                   /* 大端 */
    uint8_t  src[4];
    uint8_t  dst[4];
} __attribute__((packed));

struct net_icmp_hdr {
    uint8_t  type;
    uint8_t  code;
    uint16_t checksum;                   /* 大端 */
    uint16_t id;                         /* 大端 */
    uint16_t seq;                        /* 大端 */
} __attribute__((packed));

struct net_udp_hdr {
    uint16_t sport;                      /* 大端 */
    uint16_t dport;                      /* 大端 */
    uint16_t len;                        /* 大端: 首部 + 数据 */
    uint16_t checksum;                   /* 大端; 0 = 不校验 */
} __attribute__((packed));

struct net_tcp_hdr {
    uint16_t sport;                      /* 大端 */
    uint16_t dport;                      /* 大端 */
    uint32_t seq;                        /* 大端 */
    uint32_t ack;                        /* 大端 */
    uint8_t  doff;                       /* 高 4 位 = 首部长度/4 */
    uint8_t  flags;
    uint16_t window;                     /* 大端 */
    uint16_t checksum;                   /* 大端 */
    uint16_t urgptr;                     /* 大端 */
} __attribute__((packed));

#define NET_TCP_FIN 0x01u
#define NET_TCP_SYN 0x02u
#define NET_TCP_RST 0x04u
#define NET_TCP_PSH 0x08u
#define NET_TCP_ACK 0x10u

#define NET_ICMP_ECHO_REPLY      0u
#define NET_ICMP_DEST_UNREACH    3u
#define NET_ICMP_ECHO_REQUEST    8u
#define NET_ICMP_TIMEEXCEEDED    11u

/* ------------------------------- 字节序 ------------------------------- */

static inline uint16_t net_be16(uint16_t v)
{
    return (uint16_t)((v >> 8) | (v << 8));
}

static inline uint16_t net_rd16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline void net_wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static inline uint32_t net_rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static inline void net_wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* ------------------------------- 生命周期 / 配置 ------------------------------- */

/*
 * 初始化协议栈。**必须在 virtio_net_init() 成功之后调用**; 驱动没起来这里返回
 * -BANIX_ENOENT。可重复调用 (幂等)。成功时固定 MAC 与静态 IPv4 配置。
 */
int  net_init(void);

bool     net_ready(void);
void     net_get_mac(uint8_t mac[NET_ETH_ALEN]);
uint32_t net_local_ip(void);
uint32_t net_gateway(void);
uint32_t net_netmask(void);
uint32_t net_dns(void);

/* 诊断计数 (selftest 打印用) */
unsigned net_rx_frames(void);
unsigned net_tx_frames(void);

/* ------------------------------- 数据面 ------------------------------- */

/*
 * 收包泵: 把 NIC 里所有已完成的 RX 帧交给协议层处理, 再跑一次协议定时器
 * (ARP 重传 / TCP 超时)。**线程上下文**, 未就绪时是安全的空操作。
 * selftest 的等待循环、socket 的阻塞等待都应该调它。
 */
void net_service(void);

/* 收包泵 + 每 spin 轮让出一次 CPU。
 *
 * 等待循环必须用它而不是纯自旋 net_service(): QEMU 的 RX/TX 处理走 bottom-half,
 * 在**单线程 TCG** 下只有 guest 让出 CPU(HLT)时主循环才会跑底半部。纯自旋会把
 * 底半部饿死 —— 现象是"请求发出去了却永远等不到应答"。(这与驱动 virtio_net.c 的
 * vn_relax() 是同一个理由。)
 */
void net_poll(unsigned spin);

/* 发一个以太帧 (自动填源 MAC)。任何一条 ASSERT 失败都返回负错误码。 */
int net_eth_output(const uint8_t dst[NET_ETH_ALEN], uint16_t ethertype,
                   const void *payload, size_t len);

/* 互联网校验和 (RFC 1071), 返回**未取反**的累加值可直接续算 pseudohdr。 */
uint32_t net_checksum_add(const void *data, size_t len, uint32_t sum);
uint16_t net_checksum_finish(uint32_t sum);
static inline uint16_t net_checksum(const void *data, size_t len)
{
    return net_checksum_finish(net_checksum_add(data, len, 0u));
}

/* ------------------------------- ARP ------------------------------- */

/*
 * 解析 ip -> MAC。成功 0, 超时 -BANIX_ETIMEDOUT。
 * timeout_ms == 0 表示"只查缓存, 不发请求"。
 */
int  net_arp_resolve(uint32_t ip, uint8_t mac_out[NET_ETH_ALEN], uint32_t timeout_ms);
bool net_arp_lookup(uint32_t ip, uint8_t mac_out[NET_ETH_ALEN]);

/* ------------------------------- IPv4 ------------------------------- */

/*
 * 发一个 IPv4 报文。自动选下一跳 (同网段直发, 否则经网关) 并解析其 MAC。
 * proto 见 NET_IP_PROTO_*; payload 是 IP 载荷 (不含 IP 首部)。
 * 返回 0 / 负错误码 (EINVAL 载荷过大, ETIMEDOUT ARP 超时...)。
 */
int net_ip_output(uint32_t dst, uint8_t proto, const void *payload, size_t len);

/*
 * 同上, 但**直接指定下一跳 MAC**, 不做 ARP。给"收包路径里的应答"用
 * (ICMP echo reply / ARP 之后的 UDP): 那时源 MAC 就在手里, 绝不能再去 ARP,
 * 否则在 net_service() 里就会递归收包。
 */
int net_ip_output_mac(const uint8_t mac[NET_ETH_ALEN], uint32_t dst,
                      uint8_t proto, const void *payload, size_t len);

/* 以太层把 IPv4 载荷交给它 (net.c 的 eth_input 调)。 */
void net_ip_input(const uint8_t src_mac[NET_ETH_ALEN], const uint8_t *pkt,
                  size_t len);

/* ------------------------------- ICMP ------------------------------- */

/*
 * 发一个 ICMP echo 并等应答。成功 0 且 *rtt_ms 拿到往返毫秒; 超时
 * -BANIX_ETIMEDOUT; 收到 destination-unreachable 返回 -BANIX_ENETUNREACH。
 */
int net_icmp_ping(uint32_t ip, uint32_t timeout_ms, unsigned *rtt_ms);

/* ------------------------------- UDP ------------------------------- */

/*
 * UDP 端点: 一个本地端口 + 一个小的收报队列。这是后续 socket 层的地基 ——
 * socket 的 sendto/recvfrom 直接建在它上面。handle 是不透明整数 (>0 有效)。
 *
 * 现阶段所有访问都在**线程上下文** (net_service 也是), 单核下无需锁; 等到多线程
 * 真的并发碰同一个端点时再补锁 (socket 层接入时)。
 */
#define NET_UDP_DGRAM_MAX   512u    /* 单个数据报载荷上限 (够 DNS / 小请求) */
#define NET_UDP_QUEUE_DEPTH 8u

int  net_udp_open(uint16_t lport, uint16_t *assigned_port);   /* lport 0 = 临时端口 */
void net_udp_close(int handle);

/* 发一个数据报。成功 0。内部自动解析下一跳 MAC (可能阻塞在 ARP)。 */
int  net_udp_send(int handle, uint32_t dst_ip, uint16_t dst_port,
                  const void *data, size_t len);

/*
 * 收一个数据报。成功返回载荷字节数并回填源地址; 超时 -BANIX_ETIMEDOUT;
 * 载荷比 buf 大 -> -BANIX_EMSGSIZE (该报被丢弃)。
 */
int  net_udp_recv(int handle, uint32_t *src_ip, uint16_t *src_port,
                  void *buf, size_t len, uint32_t timeout_ms);

/* ip.c 把 IPv4 的 UDP 载荷交给它。 */
void net_udp_input(uint32_t src_ip, uint32_t dst_ip, const uint8_t *pkt, size_t len);

/* socket 层用: 本地端口 (主机序; 无效 handle 返回 0) 与"有数据报可读"判定。 */
uint16_t net_udp_local_port(int handle);
bool     net_udp_readable(int handle);

/* ------------------------------- DNS ------------------------------- */

/*
 * 解析一个 A 记录。成功 0 且 *ip_out 填好; 找不到 A -> -BANIX_ENOENT;
 * 超时 -BANIX_ETIMEDOUT; 协议错误 -> -BANIX_EINVAL。
 * 用 net_dns() (静态配置 10.0.2.3) 作服务器。name 是 "\0" 结尾的普通域名。
 */
int net_dns_query(const char *name, uint32_t timeout_ms, uint32_t *ip_out);

/* ------------------------------- TCP ------------------------------- */

/*
 * 最小 TCP **客户端** (主动打开): 足够做 HTTP(S 之前那层) —— 三次握手、发送、
 * 接收、收到对端 FIN 即 EOF、关闭。**不做**被动打开/监听 (listen/accept),
 * 不做拥塞控制 (固定单段在途 + 超时重传), 不做乱序重排 (乱序段丢弃, 靠对端重传)。
 * 这些取舍让代码量可控, 且对"请求-应答"型协议完全够用。
 *
 * handle 是不透明整数 (>0 有效)。
 *
 * 连接: 成功 0; 超时 -ETIMEDOUT; 被 RST -ECONNREFUSED/-ECONNRESET;
 * 网络不可达 -ENETUNREACH。
 */
int  net_tcp_connect(uint32_t dst_ip, uint16_t dst_port, uint32_t timeout_ms);

/* 发数据, 等到被 ACK (丢失则按 RTO 重传)。成功 0。 */
int  net_tcp_send(int handle, const void *data, size_t len);

/*
 * 收数据。返回 >0 = 读到的字节数; 0 = 对端已关闭且缓冲已读空 (EOF);
 * 超时 -ETIMEDOUT; 被重置 -ECONNRESET。
 */
int  net_tcp_recv(int handle, void *buf, size_t len, uint32_t timeout_ms);

/* 主动关闭 (发 FIN)。不阻塞等对端 (TIME_WAIT 简化处理)。 */
void net_tcp_close(int handle);

/* ip.c 把 IPv4 的 TCP 载荷交给它 (带源 MAC 供收包路径里的 ACK 用, 不再 ARP)。 */
void net_tcp_input(const uint8_t src_mac[NET_ETH_ALEN], uint32_t src_ip,
                   uint32_t dst_ip, const uint8_t *pkt, size_t len);

/* 周期处理 (重传超时)。由 net_service() 调用。 */
void net_tcp_tick(void);

/* socket 层用: 本地端口 (主机序; 无效 handle 返回 0) 与"有数据可读"判定。 */
uint16_t net_tcp_local_port(int handle);
bool     net_tcp_readable(int handle);

/* ------------------------------- 工具 ------------------------------- */

/* 把点分数值写成 "a.b.c.d"; buf 至少 16 字节。返回 buf。 */
const char *net_ip4_str(uint32_t ip, char *buf, size_t n);

#endif /* BANIX_KERNEL_NET_NET_H */
