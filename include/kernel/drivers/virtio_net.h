#ifndef BANIX_KERNEL_DRIVERS_VIRTIO_NET_H
#define BANIX_KERNEL_DRIVERS_VIRTIO_NET_H

/*
 * Banix — virtio-net 驱动 (阶段 6)。
 *
 * 支持两种 PCI 形态 (QEMU 两种都会出现):
 *   0x1AF4:0x1041  modern (virtio 1.0) —— 寄存器位置由 PCI vendor-specific
 *                  capability 描述 (COMMON_CFG / NOTIFY_CFG / DEVICE_CFG);
 *   0x1AF4:0x1000  legacy (virtio 0.9.5) —— 固定偏移在 BAR0。
 * 过渡设备 (transitional, device id 0x1000 但带 modern capability) 按 modern 走。
 *
 * ------------------------------------------------------------------ MMIO 怎么访问
 * **直接用 HHDM**: BAR 的物理基址 + g_bootinfo.hhdm_offset 就是可访问的虚拟地址。
 * 内核的 HHDM 覆盖 max(4 GiB, ram_end), 而 QEMU 的 PCI MMIO BAR 都在 4 GiB 以下,
 * 所以这里**不需要**新建页表映射 (paging_map_page 需要一段内核空洞 VA, 现在没有
 * 现成的窗口, 硬做容易踩到内核映像)。I/O BAR 走 inb/outb。
 * 全部访问都经 virtio_reg_read8/16/32/64 与 virtio_reg_write8/16/32/64 这一层。
 *
 * ------------------------------------------------------------------ 数据面
 * 轮询, 不用中断。split virtqueue, RX = 队列 0, TX = 队列 1, 各 64 项。
 * 每个超时/未就绪路径都返回 -BANIX_EAGAIN (而不是死等)。
 *
 * ------------------------------------------------------------------ RX/TX 的头部
 * virtio-net 的设备侧配置在收发缓冲里带一个 `struct virtio_net_hdr`:
 *   legacy (无 VERSION_1): 10 字节;  modern (VIRTIO_F_VERSION_1): 12 字节
 *   (多出的 4 字节是 num_buffers, 只有 MRG_RXBUF 才用到, 但 1.0 的头部尺寸就是 12)
 * 本驱动**不**协商 MRG_RXBUF 与任何 offload, 头部全 0:
 *   - send(): 前面补 hdr_len 个 0 字节, 再把调用方的帧放在后面;
 *   - recv(): 跳过 hdr_len 字节, 只把**以太帧**交给调用方。
 * 这样阶段 7 的协议栈拿到的就是干净的以太帧, 不用关心 virtio 的头部细节。
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ------------------------------- PCI 标识 ------------------------------- */

#define VIRTIO_PCI_VENDOR_ID          0x1AF4u
#define VIRTIO_PCI_DEVICE_NET_LEGACY  0x1000u
#define VIRTIO_PCI_DEVICE_NET_MODERN  0x1041u

/* PCI capability id / virtio capability 类型 */
#define VIRTIO_PCI_CAP_ID_VENDOR  0x09u
#define VIRTIO_PCI_CAP_COMMON_CFG 0x01u
#define VIRTIO_PCI_CAP_NOTIFY_CFG 0x02u
#define VIRTIO_PCI_CAP_ISR_CFG    0x03u
#define VIRTIO_PCI_CAP_DEVICE_CFG 0x04u

/* ------------------------------- 状态位 ------------------------------- */

#define VIRTIO_STATUS_ACKNOWLEDGE        0x01u
#define VIRTIO_STATUS_DRIVER             0x02u
#define VIRTIO_STATUS_DRIVER_OK          0x04u
#define VIRTIO_STATUS_FEATURES_OK        0x08u
#define VIRTIO_STATUS_DEVICE_NEEDS_RESET 0x40u
#define VIRTIO_STATUS_FAILED             0x80u

/* ------------------------------- feature 位 ------------------------------- */

#define VIRTIO_F_VERSION_1   (1ull << 32)   /* modern 必须协商 */
#define VIRTIO_NET_F_MAC     (1ull << 5)    /* 设备配置里有 6 字节 MAC */
#define VIRTIO_NET_F_STATUS  (1ull << 16)   /* 有 link status (本驱动不依赖) */

/* ------------------------------- modern: common cfg 偏移 ------------------------------- */

#define VIRTIO_COMMON_DEVICE_FEATURE_SELECT 0x00u
#define VIRTIO_COMMON_DEVICE_FEATURE        0x04u
#define VIRTIO_COMMON_DRIVER_FEATURE_SELECT 0x08u
#define VIRTIO_COMMON_DRIVER_FEATURE        0x0Cu
#define VIRTIO_COMMON_MSIX_CONFIG           0x10u
#define VIRTIO_COMMON_NUM_QUEUES            0x12u
#define VIRTIO_COMMON_DEVICE_STATUS         0x14u
#define VIRTIO_COMMON_CONFIG_GENERATION     0x15u

/*
 * 每队列字段 (modern)。**没有"按队列步进的数组"**: 队列是用
 * queue_select (0x16) 选中的, 之后所有 queue_* 字段都在这几个**固定**偏移上。
 * (曾经按 0x16 + qsel*0x16 去算偏移, 那是错的 —— 会写进相邻队列的字段里,
 *  现象是环地址寄存器读出乱七八糟的值, 而设备侧一声不吭。)
 */
#define VIRTIO_COMMON_QUEUE_SELECT          0x16u
#define VIRTIO_COMMON_QUEUE_SIZE            0x18u   /* u16: 设备最大值; 驱动写协商值 */
#define VIRTIO_COMMON_QUEUE_MSIX_VECTOR     0x1Au
#define VIRTIO_COMMON_QUEUE_ENABLE          0x1Cu   /* u16: 写 1 启用 */
#define VIRTIO_COMMON_QUEUE_NOTIFY_OFF      0x1Eu   /* u16: notify 偏移 (乘 multiplier) */
#define VIRTIO_COMMON_QUEUE_DESC            0x20u   /* u64: **物理地址** */
#define VIRTIO_COMMON_QUEUE_AVAIL           0x28u   /* u64: **物理地址** */
#define VIRTIO_COMMON_QUEUE_USED            0x30u   /* u64: **物理地址** */

/* ------------------------------- legacy: BAR0 固定偏移 -------------------------------
 * 这是 virtio 0.9.5 的 legacy 布局 (与 Linux 的 virtio_pci_legacy.h 一致)。
 * 特别注意 status = 0x12 而不是 0x08: 0x08 是 QueuePFN, 0x14 是 device config
 * (net 的 MAC 就在 0x14), 0x10 才是 QueueNotify —— 把这两个搞反, 写 status 会
 * 写进队列页号寄存器, 现象是"什么都没发生", 极难查。
 */
#define VIRTIO_LEGACY_HOST_FEATURES   0x00u   /* u32, RO */
#define VIRTIO_LEGACY_GUEST_FEATURES  0x04u   /* u32, RW */
#define VIRTIO_LEGACY_QUEUE_PFN       0x08u   /* u32, 队列基址 >> 12 */
#define VIRTIO_LEGACY_QUEUE_NUM       0x0Cu   /* u16, 队列项数 */
#define VIRTIO_LEGACY_QUEUE_SELECT    0x0Eu   /* u16 */
#define VIRTIO_LEGACY_QUEUE_NOTIFY    0x10u   /* u16, 写队列号 */
#define VIRTIO_LEGACY_STATUS          0x12u   /* u8 */
#define VIRTIO_LEGACY_ISR             0x13u   /* u8 */
#define VIRTIO_LEGACY_DEVICE_CONFIG   0x14u   /* net: 6 字节 MAC */

/* ------------------------------- 队列与缓冲尺寸 ------------------------------- */

#define VIRTIO_NET_QUEUE_SIZE      64u    /* 我们**想要**的项数 (modern 取 min(设备, 这个)) */
#define VIRTIO_NET_QUEUE_RX        0u
#define VIRTIO_NET_QUEUE_TX        1u
#define VIRTIO_NET_QUEUE_COUNT     2u

#define VIRTIO_NET_MAX_FRAME       1514u  /* 以太帧 (不含 FCS) */
#define VIRTIO_NET_HDR_LEN_LEGACY  10u
#define VIRTIO_NET_HDR_LEN_MODERN  12u

#define VIRTIO_NET_RX_BUF_SIZE     2048u  /* 够放下 hdr + 1514 */
#define VIRTIO_NET_TX_BUF_SIZE     2048u
/*
 * 队列项数的**硬上限**。注意 legacy 的队列大小由**设备**决定, 不是我们说了算:
 * QEMU 的 legacy virtio-net 报 256, 并且忽略对 QueueNum 的写入 (实测: 写 64 回读 256)。
 * 所以环结构必须能装下 256 项 (16*256 + 6 + 2*256 + 6 + 8*256 = 4118 字节 -> 2 页),
 * 而**缓冲区**只按 VIRTIO_NET_QUEUE_SIZE 个准备: 描述符只用前 nbuf 个, 设备只可能返回
 * 我们发布过的 id。这样 legacy(256) 与 modern(64) 都只需要约 264 KiB 的页。
 */
#define VIRTIO_NET_MAX_QUEUE_SIZE  256u

/*
 * 轮询上界。**每个** spin 都有界, 用完返回 -BANIX_EAGAIN, 绝不死等。
 * 用 #ifndef 包起来是**故意的**: 宿主机单元测试用 -D 把它们调到很小, 就能在毫秒级
 * 断言"超时路径确实有界并且会返回", 而不必真的转一百万圈。
 */
#ifndef VIRTIO_NET_TX_POLL_MAX
#define VIRTIO_NET_TX_POLL_MAX   1000000u   /* TX 等 used ring 的上界 */
#endif
#ifndef VIRTIO_NET_RECV_POLL_MAX
#define VIRTIO_NET_RECV_POLL_MAX 1u         /* RX 只探一轮: 没有就 EAGAIN */
#endif
#ifndef VIRTIO_NET_INIT_POLL_MAX
#define VIRTIO_NET_INIT_POLL_MAX 100000u    /* 等设备复位/状态位回读的上界 */
#endif

/* ------------------------------- 一段寄存器区域 ------------------------------- */

struct virtio_reg_region {
    uint64_t base;    /* I/O: 端口号;  MMIO: **已经加上 hhdm_offset** 的虚拟地址 */
    uint32_t size;    /* 窗口字节数; 0 = 未知 */
    bool     is_io;   /* true = I/O 空间 (inb/outb), false = MMIO */
    bool     valid;   /* 是否可用 (BAR 没被固件分配地址时为 false) */
};

/* ------------------------------- 低层寄存器访问 (weak, 宿主机单测的替换点) -------------------------------
 * 与 pci.c 的 pci_config_read32/write32 同一套路: 内核里用的是下面的真实实现,
 * 宿主机单元测试提供强符号即可把整个设备换成假寄存器组。
 * 加 noinline 是为了**防止编译器把 weak 定义内联进调用方** —— 一旦内联, 测试的
 * 强符号就再也不会被调到, 而现象是"测试通过了但测的是真实端口 I/O", 比失败更糟。
 */
uint8_t  virtio_reg_read8 (const struct virtio_reg_region *r, uint32_t off);
uint16_t virtio_reg_read16(const struct virtio_reg_region *r, uint32_t off);
uint32_t virtio_reg_read32(const struct virtio_reg_region *r, uint32_t off);
uint64_t virtio_reg_read64(const struct virtio_reg_region *r, uint32_t off);
void     virtio_reg_write8 (const struct virtio_reg_region *r, uint32_t off, uint8_t  v);
void     virtio_reg_write16(const struct virtio_reg_region *r, uint32_t off, uint16_t v);
void     virtio_reg_write32(const struct virtio_reg_region *r, uint32_t off, uint32_t v);
void     virtio_reg_write64(const struct virtio_reg_region *r, uint32_t off, uint64_t v);

/* ------------------------------- 对外接口 (阶段 7 的 TCP/IP 栈按这个取网卡) -------------------------------
 *
 * 用法:
 *     if (virtio_net_init() == BANIX_OK) {
 *         uint8_t mac[6];
 *         virtio_net_get_mac(mac);
 *         ... virtio_net_recv(frame, sizeof frame) ...
 *         ... virtio_net_send(frame, len) ...
 *     }
 */

/* 初始化。返回 BANIX_OK, 或负错误码:
 *   -BANIX_ENOENT   总线上没有 1AF4:1000/1041 的网络设备 (正常情况, **不 panic**)
 *   -BANIX_ENOSYS   找到了设备但不满足必要能力 (缺 VIRTIO_NET_F_MAC、
 *                   FEATURES_OK 回读失败、队列尺寸协商不了等)
 *   -BANIX_ENOMEM   pmm 分配队列/缓冲页失败
 *   -BANIX_EFAULT   BAR 未分配地址 / 没有 HHDM / capability 指向非法区域
 * 可以重复调用: 已经 ready 时直接返回 BANIX_OK。 */
int virtio_net_init(void);

/* 初始化成功且 DRIVER_OK 已置位 */
bool virtio_net_ready(void);

/* 取 MAC (6 字节)。未 ready 时全 0。mac == NULL 安全忽略。 */
void virtio_net_get_mac(uint8_t mac[6]);

/* 发一帧以太帧 (不含 virtio 头部, 驱动自己补)。len 是**帧字节数**。
 * 成功 (设备已消费该 descriptor) 返回 BANIX_OK;
 *   -BANIX_ENOENT   还没 ready
 *   -BANIX_EINVAL   buf == NULL 或 len == 0
 *   -BANIX_EMSGSIZE len > VIRTIO_NET_MAX_FRAME
 *   -BANIX_EAGAIN   descriptor 环满, 或等 used ring 超时 (descriptor 仍占用) */
int virtio_net_send(const void *buf, size_t len);

/* 取一帧以太帧 (驱动剥掉 virtio 头部)。len 是**调用方缓冲区**的字节数。
 * 返回帧字节数 (> 0); 没有帧时返回 -BANIX_EAGAIN (**不死等**)。
 *   -BANIX_ENOENT   还没 ready
 *   -BANIX_EINVAL   buf == NULL 或 len == 0
 *   -BANIX_EMSGSIZE 帧比调用方缓冲区大 (该帧被丢弃) */
int virtio_net_recv(void *buf, size_t len);

#endif /* BANIX_KERNEL_DRIVERS_VIRTIO_NET_H */
