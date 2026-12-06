/*
 * Banix — virtio-net 驱动 (阶段 6)。
 *
 * 结构:
 *   1. 低层寄存器访问 (weak, 宿主机单测替换点)
 *   2. split virtqueue 的环布局与访问器
 *   3. PCI 发现 + modern capability 解析
 *   4. feature 协商 (modern / legacy 两条路径)
 *   5. 队列建立 (尺寸协商 + 物理页 + 寄存器上报)
 *   6. 轮询数据面 (send / recv)
 *
 * 三条纪律:
 *   - 每个等待都有常量上界, 超时返回 -BANIX_EAGAIN/-BANIX_ENOSYS, **绝不死等**;
 *   - 队列地址寄存器填**物理地址**, 而 CPU 侧一律用 hhdm_offset 换出的虚拟地址访问
 *     (同一个页, 两个视图) —— 这一点搞反了会静默写坏内存;
 *   - 全文件零 panic: 找不到设备、协商失败、分配失败都返回负错误码。
 */

#include <kernel/drivers/virtio_net.h>

#include <kernel/bootinfo.h>
#include <kernel/io.h>
#include <kernel/kprintf.h>
#include <kernel/paging.h>
#include <kernel/pci.h>
#include <kernel/pmm.h>
#include <kernel/sched.h>        /* sched_yield/sched_thread_count: TX 等待时让出 CPU */

#include <banix/error.h>

#include <stddef.h>

/* ============================ 1. 低层寄存器访问 (weak) ============================ */

static uint8_t vn_mmio_read8(uint64_t addr)
{
    return *(volatile uint8_t *)(uintptr_t)addr;
}

static uint16_t vn_mmio_read16(uint64_t addr)
{
    return *(volatile uint16_t *)(uintptr_t)addr;
}

static void vn_mmio_write8(uint64_t addr, uint8_t v)
{
    *(volatile uint8_t *)(uintptr_t)addr = v;
}

static void vn_mmio_write16(uint64_t addr, uint16_t v)
{
    *(volatile uint16_t *)(uintptr_t)addr = v;
}

/*
 * noinline: weak 定义一旦被编译器内联进调用方, 宿主机测试的强符号就永远不会被调到
 * —— 那种"测试全绿但测的是真端口 I/O"的假象比测试失败危险得多。
 */
#define VN_WEAK_ACCESS __attribute__((weak, noinline))

VN_WEAK_ACCESS uint8_t virtio_reg_read8(const struct virtio_reg_region *r, uint32_t off)
{
    if (r->is_io)
        return inb((uint16_t)(r->base + off));
    return vn_mmio_read8(r->base + off);
}

VN_WEAK_ACCESS uint16_t virtio_reg_read16(const struct virtio_reg_region *r, uint32_t off)
{
    if (r->is_io)
        return inw((uint16_t)(r->base + off));
    return vn_mmio_read16(r->base + off);
}

VN_WEAK_ACCESS uint32_t virtio_reg_read32(const struct virtio_reg_region *r, uint32_t off)
{
    if (r->is_io)
        return inl((uint16_t)(r->base + off));
    return mmio_read32(r->base + off);
}

VN_WEAK_ACCESS uint64_t virtio_reg_read64(const struct virtio_reg_region *r, uint32_t off)
{
    if (r->is_io) {
        const uint32_t lo = inl((uint16_t)(r->base + off));
        const uint32_t hi = inl((uint16_t)(r->base + off + 4u));
        return ((uint64_t)hi << 32) | lo;
    }
    return mmio_read64(r->base + off);
}

VN_WEAK_ACCESS void virtio_reg_write8(const struct virtio_reg_region *r, uint32_t off, uint8_t v)
{
    if (r->is_io)
        outb((uint16_t)(r->base + off), v);
    else
        vn_mmio_write8(r->base + off, v);
}

VN_WEAK_ACCESS void virtio_reg_write16(const struct virtio_reg_region *r, uint32_t off, uint16_t v)
{
    if (r->is_io)
        outw((uint16_t)(r->base + off), v);
    else
        vn_mmio_write16(r->base + off, v);
}

VN_WEAK_ACCESS void virtio_reg_write32(const struct virtio_reg_region *r, uint32_t off, uint32_t v)
{
    if (r->is_io)
        outl((uint16_t)(r->base + off), v);
    else
        mmio_write32(r->base + off, v);
}

VN_WEAK_ACCESS void virtio_reg_write64(const struct virtio_reg_region *r, uint32_t off, uint64_t v)
{
    if (r->is_io) {
        outl((uint16_t)(r->base + off), (uint32_t)(v & 0xFFFFFFFFu));
        outl((uint16_t)(r->base + off + 4u), (uint32_t)(v >> 32));
    } else {
        mmio_write64(r->base + off, v);
    }
}

/* ============================ 2. virtqueue 环布局 ============================ */

/* split virtqueue 的环结构 (与 virtio 1.0 §2.6 逐字段一致; 全部小端) */
struct vring_desc {
    uint64_t addr;
    uint32_t len;
    uint16_t flags;
    uint16_t next;
};

#define VRING_DESC_F_NEXT  0x0001u
#define VRING_DESC_F_WRITE 0x0002u   /* 设备写 (RX 用) */

struct vring_used_elem {
    uint32_t id;
    uint32_t len;
};

/* 环内偏移: desc | avail | used 三段连续, 后两段要各自对齐 */
static uint32_t vn_avail_off(uint16_t qsize)
{
    return 16u * (uint32_t)qsize;
}

/*
 * used 环的对齐要求是 **4096**, 不是 4。
 *
 * 这是实机踩出来的: legacy 设备**自己**按 (QueuePFN<<12) + desc 区 + avail 区 算出
 * used 环的位置, 而它用的对齐是 QEMU 的 VIRTIO_PCI_VRING_ALIGN = 4096。
 * 我们只按 4 对齐 (4616), 设备却把 used 环写在 8192 (256 项时), 于是
 * "设备明明消费了 descriptor (QEMU trace 里 virtio_queue_notify n=1 之后紧跟
 *  virtio_notify), 而我们的 used_idx 永远是 0" —— TX 每次都在轮询里超时, RX 也
 * 永远收不到帧。descriptor 环与 avail 环没有这个对齐要求 (avail 紧跟 desc)。
 * modern 路径虽然把 used 地址显式写给设备, 也用同一个偏移, 保持一致。
 */
#define VIRTIO_VRING_ALIGN 4096u

static uint32_t vn_used_off(uint16_t qsize)
{
    const uint32_t a = vn_avail_off(qsize) + 6u + 2u * (uint32_t)qsize;
    return (a + (VIRTIO_VRING_ALIGN - 1u)) & ~(VIRTIO_VRING_ALIGN - 1u);
}

static uint32_t vn_ring_bytes(uint16_t qsize)
{
    return vn_used_off(qsize) + 6u + 8u * (uint32_t)qsize;
}

struct vn_queue {
    uint16_t qsize;
    uint64_t ring_phys;      /* desc 的物理地址 (avail/used 按偏移跟在后面) */
    uint8_t *ring;           /* 同一段页的 HHDM 虚拟地址 */
    uint16_t last_avail;     /* 已放进 avail 的项数 (驱动侧计数) */
    uint16_t last_used;      /* 已消费的 used 项数 */
    uint16_t notify_off;     /* modern: notify 偏移 (要乘 multiplier) */
    uint64_t buf_phys;       /* 本队列的缓冲区物理地址 */
    uint8_t *buf;            /* 缓冲区虚拟地址 */
    uint16_t buf_stride;     /* 每个缓冲的字节数 */
    uint16_t nbuf;           /* 实际准备的缓冲/描述符个数 = min(qsize, 我们要的 64) */
};

/* 设备与状态 */
struct vn_dev {
    bool     ready;
    bool     modern;
    uint16_t hdr_len;
    uint64_t features;
    uint8_t  mac[6];
    uint16_t qsize;
    uint32_t pci_index;

    struct virtio_reg_region common;   /* modern: COMMON_CFG 区域 */
    struct virtio_reg_region notify;   /* modern: NOTIFY_CFG 区域 */
    struct virtio_reg_region device;   /* modern: DEVICE_CFG 区域 (MAC) */
    struct virtio_reg_region legacy;   /* legacy: BAR0 */

    uint32_t notify_mult;

    struct vn_queue rx;
    struct vn_queue tx;

    uint16_t tx_head;        /* 下一个要用的 TX descriptor */
    uint16_t tx_inflight;    /* 已交给设备但还没被消费的 TX descriptor 数 */
};

static struct vn_dev g_dev;

/* 所有静态状态都靠这一句清零, 不依赖 .bss 的隐式清零 (重复 init 也正确) */
static void vn_reset_state(void)
{
    uint8_t *p = (uint8_t *)&g_dev;
    for (size_t i = 0; i < sizeof(g_dev); i++)
        p[i] = 0;
}

static void vn_memcpy(void *dst, const void *src, size_t n)
{
    uint8_t       *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;

    for (size_t i = 0; i < n; i++)
        d[i] = s[i];
}

/* 编译屏障: 保证环写入在 idx 更新之前对设备可见 (x86 上不需要 mfence, 但必须挡住重排) */
static void vn_barrier(void)
{
    __asm__ volatile ("" : : : "memory");
}

/*
 * 等设备时的"让出 CPU"。
 *
 * **为什么不能纯自旋**: QEMU 的 virtio-net TX 走 bottom-half, 由 QEMU 主循环执行;
 * 而**单线程 TCG** 下主循环只有 guest 执行 HLT(让出 CPU)时才会跑。纯自旋会把 TX
 * BH 饿死, 现象极具迷惑性: "第一个包永远发不出去(TX poll 超时), 之后的包因为外部
 * 等待把时间拉长了反而能出去" —— 实测 multi-thread TCG 同一个镜像全绿, 单线程
 * 全红, 就是这个原因。
 *
 * sched_yield(): 没有别的可运行线程时调度器切到 idle, idle 开中断 HLT, QEMU 主循环
 * 得以上来跑 BH; 下一个定时器 tick 再把我们唤醒。这与仓库里 futex(linux_task.c) /
 * linux_info 的"让出 CPU 轮询"是同一套做法。
 *
 * 调度器还没起来时(sched_thread_count <= 1)只自旋, 不影响早期初始化。
 */
static void vn_relax(void)
{
    if (sched_thread_count() > 1u)
        sched_yield();

    /*
     * 关键的一步: 即使 sched_yield() 因为"只有自己在就绪队列里"而直接返回
     * (sched.c 的 next==current 分支), 也必须**真的停一下 CPU** —— 只有 guest
     * 执行 HLT 退出, QEMU 主循环才会去跑 virtio 的 TX bottom-half。
     *
     * 分两种上下文 (2026-10-31 补):
     *   - 中断已开 (纯内核线程): 直接 hlt;
     *   - 中断已关 (syscall 入口经 FMASK 清 IF, 或关中断临界区): **旧代码在这里
     *     直接跳过 hlt**, 于是"用户在 syscall 里发起的包"永远等不到 TX BH。
     *     真机现象: guest 里的 python3 解析 example.com 时, DNS 的 UDP 查询
     *       [virtio-net] TX poll timed out after 1000000 iterations
     *       socket.gaierror: [Errno -3] Temporary failure in name resolution
     *     而同一份代码在 st_net() 的内核线程里 (IF=1) 一直是通的 —— 差别只在 IF。
     *
     *     网络栈这条路径**不持任何自旋锁** (单线程轮询设计), 所以可以临时开中断
     *     hlt 一下: 定时器 tick 会唤醒我们, 期间 QEMU 得以推进 TX BH; 醒来后精确
     *     还原调用者的 IF。这与 linux_syscall.c 的 poll/select 在 syscall 上下文里
     *     睡 tick 的做法同源。
     */
    if (intr_enabled()) {
        cpu_halt();
    } else {
        uint64_t f = intr_save();
        intr_enable();
        cpu_halt();
        intr_restore(f);
    }
}

static void *vn_phys_to_virt(uint64_t phys)
{
    return (void *)(uintptr_t)(g_bootinfo.hhdm_offset + phys);
}

/* 环访问器: 全部经 HHDM 虚拟地址, 但寄存器里填的是物理地址 */
static volatile struct vring_desc *vn_descs(const struct vn_queue *q)
{
    return (volatile struct vring_desc *)q->ring;
}

static volatile uint16_t *vn_avail_idx(const struct vn_queue *q)
{
    return (volatile uint16_t *)(q->ring + vn_avail_off(q->qsize) + 2u);
}

static volatile uint16_t *vn_avail_ring(const struct vn_queue *q)
{
    return (volatile uint16_t *)(q->ring + vn_avail_off(q->qsize) + 4u);
}

static volatile uint16_t *vn_used_idx(const struct vn_queue *q)
{
    return (volatile uint16_t *)(q->ring + vn_used_off(q->qsize) + 2u);
}

static volatile struct vring_used_elem *vn_used_ring(const struct vn_queue *q)
{
    return (volatile struct vring_used_elem *)(q->ring + vn_used_off(q->qsize) + 4u);
}

/* 把 descriptor id 挂到 avail 环并推 idx。顺序不能反: 先写环项, 屏障, 再更新 idx。 */
static void vn_avail_add(struct vn_queue *q, uint16_t id)
{
    volatile uint16_t *ring = vn_avail_ring(q);

    ring[q->last_avail % q->qsize] = id;
    vn_barrier();
    q->last_avail = (uint16_t)(q->last_avail + 1u);
    *vn_avail_idx(q) = q->last_avail;
    vn_barrier();
}

static void vn_notify(uint16_t qsel, uint16_t notify_off)
{
    if (g_dev.modern) {
        const uint32_t rel = (uint32_t)((uint64_t)notify_off * g_dev.notify_mult);
        virtio_reg_write16(&g_dev.notify, rel, qsel);
    } else {
        virtio_reg_write16(&g_dev.legacy, VIRTIO_LEGACY_QUEUE_NOTIFY, qsel);
    }
}

/* ============================ 3. PCI 发现 + capability 解析 ============================ */

struct vn_caps {
    bool     has_common;
    bool     has_notify;
    bool     has_device;
    struct virtio_reg_region common;
    struct virtio_reg_region notify;
    struct virtio_reg_region device;
    uint32_t notify_mult;
};

/*
 * 找 virtio 网络设备。
 * 这里**遍历整张表**而不是只调 pci_find_class(NETWORK, 0) 一次: 后者只给第一个匹配,
 * 机器上有多张网卡时, 第一张不是 virtio 就再也找不到第二张了。过滤条件与
 * pci_find_class 完全一致 (class/subclass), 只是多了 vendor/device 判定。
 */
static bool vn_pci_find(uint32_t *out_index, bool *out_modern_hint)
{
    const uint32_t n = pci_device_count();

    for (uint32_t i = 0; i < n; i++) {
        const struct pci_device *d = pci_device_at(i);

        if (d == NULL)
            continue;
        if (d->class_code != PCI_CLASS_NETWORK || d->subclass != 0x00u)
            continue;
        if (d->vendor_id != VIRTIO_PCI_VENDOR_ID)
            continue;
        if (d->device_id != VIRTIO_PCI_DEVICE_NET_MODERN &&
            d->device_id != VIRTIO_PCI_DEVICE_NET_LEGACY)
            continue;

        *out_index = i;
        *out_modern_hint = (d->device_id == VIRTIO_PCI_DEVICE_NET_MODERN);
        return true;
    }

    return false;
}

/* 把 (bar, offset, length) 解析成一段可访问区域 */
static bool vn_region_from_bar(const struct pci_device *d, uint8_t bar_index,
                               uint32_t offset, uint32_t length,
                               struct virtio_reg_region *out)
{
    if (bar_index >= PCI_BAR_COUNT || bar_index >= d->bar_total)
        return false;

    const struct pci_bar *b = &d->bars[bar_index];
    if (b->kind == PCI_BAR_NONE || !b->valid)
        return false;   /* BAR 没被固件分配地址: 阶段 6 不做重分配, 直接放弃 */

    /* 窗口必须装得下 (size 未知时不做这个检查) */
    if (b->size != 0 && (uint64_t)offset + (uint64_t)length > b->size)
        return false;

    out->is_io = (b->kind == PCI_BAR_IO);
    out->size  = (length != 0) ? length : (uint32_t)b->size;
    out->valid = true;

    if (out->is_io) {
        out->base = b->base + offset;                 /* 端口号 */
    } else {
        if (!g_bootinfo.hhdm_available)
            return false;

        /*
         * MMIO 必须整个落在 HHDM 覆盖范围之内。
         *
         * 这一条是**实测踩出来的**, 不是理论顾虑: QEMU 的 transitional
         * virtio-net-pci 把 modern 寄存器 (COMMON/NOTIFY/DEVICE_CFG) 放在 **BAR4** ——
         * 一个 64 位 prefetchable BAR, 实测地址 0xc000000000 (48 GiB)。
         * 而内核的 HHDM 只覆盖 max(4 GiB, ram_end), 于是
         *     hhdm_offset + 0xc000000000 = 0xffff80c000000000
         * 是一个**没有映射**的虚拟地址, 往上面的 device_status (偏移 0x14) 写一个 0
         * 立刻 #PF:
         *     exception 0x0e (#PF) error=0x2 (write, not-present)
         *     cr2=0xffff80c000000014   -> panic
         * 也就是说 "bar_base + hhdm_offset" 这个公式只在 BAR 处于覆盖范围内时成立;
         * 64 位 BAR 常态性地落在 4 GiB 以上, 所以这个检查是必需的。
         *
         * 覆盖不到就返回 false, 由调用方处理, 且**两种结局都不会 panic**:
         *   - transitional 设备 (id 0x1000): 退回 legacy BAR0 (I/O 空间, inb/outb,
         *     根本不需要映射) —— modern capability 全部被拒后 use_modern 自然为 false;
         *   - modern-only 设备 (id 0x1041): 干净地返回 -BANIX_EFAULT。
         */
        const uint64_t bar_phys = b->base + (uint64_t)offset;
        const uint64_t span     = (uint64_t)((length != 0u) ? length : b->size);
        const uint64_t limit    = paging_hhdm_limit();

        if (span == 0u || bar_phys >= limit || (limit - bar_phys) < span)
            return false;

        out->base = g_bootinfo.hhdm_offset + bar_phys;
    }

    return true;
}

/*
 * 遍历 PCI capability list, 收集 virtio 的 COMMON_CFG / NOTIFY_CFG / DEVICE_CFG。
 * 遍历**有界** (最多 48 个 cap): capability list 是设备给的, 万一成环, 无界遍历会挂死内核。
 */
static int vn_scan_virtio_caps(const struct pci_device *d, struct vn_caps *out)
{
    const uint16_t status = pci_config_read16(d->bus, d->device, d->function, PCI_CFG_STATUS);
    if ((status & 0x0010u) == 0u)
        return 0;   /* 没有 capability list */

    uint8_t ptr = (uint8_t)(pci_config_read8(d->bus, d->device, d->function, 0x34u) & 0xFCu);
    int     found = 0;

    for (int guard = 0; ptr != 0u && guard < 48; guard++) {
        const uint8_t cap_id  = pci_config_read8(d->bus, d->device, d->function, (uint8_t)ptr);
        const uint8_t next    = pci_config_read8(d->bus, d->device, d->function, (uint8_t)(ptr + 1u));
        const uint8_t cap_len = pci_config_read8(d->bus, d->device, d->function, (uint8_t)(ptr + 2u));

        if (cap_id == VIRTIO_PCI_CAP_ID_VENDOR && cap_len >= 16u) {
            const uint8_t  cfg_type = pci_config_read8(d->bus, d->device, d->function, (uint8_t)(ptr + 3u));
            const uint8_t  bar      = pci_config_read8(d->bus, d->device, d->function, (uint8_t)(ptr + 4u));
            const uint32_t offset   = pci_config_read32(d->bus, d->device, d->function, (uint8_t)(ptr + 8u));
            const uint32_t length   = pci_config_read32(d->bus, d->device, d->function, (uint8_t)(ptr + 12u));

            if (cfg_type == VIRTIO_PCI_CAP_COMMON_CFG &&
                vn_region_from_bar(d, bar, offset, length, &out->common)) {
                out->has_common = true;
                found++;
            } else if (cfg_type == VIRTIO_PCI_CAP_NOTIFY_CFG && cap_len >= 20u &&
                       vn_region_from_bar(d, bar, offset, length, &out->notify)) {
                out->notify_mult = pci_config_read32(d->bus, d->device, d->function, (uint8_t)(ptr + 16u));
                out->has_notify = true;
                found++;
            } else if (cfg_type == VIRTIO_PCI_CAP_DEVICE_CFG &&
                       vn_region_from_bar(d, bar, offset, length, &out->device)) {
                out->has_device = true;
                found++;
            }
            /* ISR_CFG 不需要: 数据面是轮询, 不接中断 */
        }

        ptr = (uint8_t)(next & 0xFCu);
    }

    return found;
}

/* ============================ 4. feature 协商 ============================ */

static void vn_queue_select(uint16_t qsel)
{
    virtio_reg_write16(&g_dev.common, VIRTIO_COMMON_QUEUE_SELECT, qsel);
}

static uint8_t vn_status_read(void)
{
    if (g_dev.modern)
        return virtio_reg_read8(&g_dev.common, VIRTIO_COMMON_DEVICE_STATUS);

    return virtio_reg_read8(&g_dev.legacy, VIRTIO_LEGACY_STATUS);
}

static void vn_status_write(uint8_t value)
{
    if (g_dev.modern)
        virtio_reg_write8(&g_dev.common, VIRTIO_COMMON_DEVICE_STATUS, value);
    else
        virtio_reg_write8(&g_dev.legacy, VIRTIO_LEGACY_STATUS, value);
}

/* 写状态并回读校验: 每一步都要确认设备真的接受, 而不是"写了就当成功" */
static int vn_status_write_checked(uint8_t value, uint8_t must_have)
{
    vn_status_write(value);

    const uint8_t got = vn_status_read();
    if ((got & must_have) != must_have) {
        kprintf("[virtio-net] status write 0x%02x not accepted (read back 0x%02x)\n",
                (unsigned)value, (unsigned)got);
        return BANIX_ENOSYS;
    }

    return BANIX_OK;
}

static uint64_t vn_device_features_read(void)
{
    if (g_dev.modern) {
        /* 设备特性是 64 位, 分两个 32 位窗口读: select=0 -> 低 32, select=1 -> 高 32 */
        virtio_reg_write32(&g_dev.common, VIRTIO_COMMON_DEVICE_FEATURE_SELECT, 0u);
        const uint32_t lo = virtio_reg_read32(&g_dev.common, VIRTIO_COMMON_DEVICE_FEATURE);
        virtio_reg_write32(&g_dev.common, VIRTIO_COMMON_DEVICE_FEATURE_SELECT, 1u);
        const uint32_t hi = virtio_reg_read32(&g_dev.common, VIRTIO_COMMON_DEVICE_FEATURE);
        return ((uint64_t)hi << 32) | (uint64_t)lo;
    }

    return (uint64_t)virtio_reg_read32(&g_dev.legacy, VIRTIO_LEGACY_HOST_FEATURES);
}

static void vn_driver_features_write(uint64_t features)
{
    if (g_dev.modern) {
        virtio_reg_write32(&g_dev.common, VIRTIO_COMMON_DRIVER_FEATURE_SELECT, 0u);
        virtio_reg_write32(&g_dev.common, VIRTIO_COMMON_DRIVER_FEATURE, (uint32_t)(features & 0xFFFFFFFFu));
        virtio_reg_write32(&g_dev.common, VIRTIO_COMMON_DRIVER_FEATURE_SELECT, 1u);
        virtio_reg_write32(&g_dev.common, VIRTIO_COMMON_DRIVER_FEATURE, (uint32_t)(features >> 32));
        virtio_reg_write32(&g_dev.common, VIRTIO_COMMON_DRIVER_FEATURE_SELECT, 0u);
    } else {
        virtio_reg_write32(&g_dev.legacy, VIRTIO_LEGACY_GUEST_FEATURES, (uint32_t)(features & 0xFFFFFFFFu));
    }
}

/* modern: reset -> ACK -> DRIVER -> features -> FEATURES_OK(回读) -> (队列) -> DRIVER_OK */
static int vn_negotiate_modern(void)
{
    int rc;

    /* 1) 复位: status = 0, 回读必须也是 0 */
    vn_status_write(0u);
    {
        uint32_t i;
        for (i = 0; i < VIRTIO_NET_INIT_POLL_MAX; i++) {
            if (vn_status_read() == 0u)
                break;
        }
        if (vn_status_read() != 0u) {
            kprintf("[virtio-net] device did not reset (status=0x%02x)\n", (unsigned)vn_status_read());
            return BANIX_ENOSYS;
        }
    }

    rc = vn_status_write_checked(VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_ACKNOWLEDGE);
    if (rc != BANIX_OK)
        return rc;

    rc = vn_status_write_checked(VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER,
                                 VIRTIO_STATUS_DRIVER);
    if (rc != BANIX_OK)
        return rc;

    /* 2) feature 协商 */
    const uint64_t devf = vn_device_features_read();
    const uint64_t want = VIRTIO_NET_F_MAC | VIRTIO_F_VERSION_1;

    if ((devf & VIRTIO_NET_F_MAC) == 0u) {
        kprintf("[virtio-net] device does not offer VIRTIO_NET_F_MAC (features=0x%llx)\n",
                (unsigned long long)devf);
        return BANIX_ENOSYS;
    }
    if ((devf & VIRTIO_F_VERSION_1) == 0u) {
        kprintf("[virtio-net] modern device did not offer VIRTIO_F_VERSION_1\n");
        return BANIX_ENOSYS;
    }

    vn_driver_features_write(want);
    g_dev.features = want;

    /* 3) FEATURES_OK 并**回读确认** —— 设备不接受就说明它不支持我们选的某个 feature,
       此时必须停手: 继续往下走等于用一个设备没同意的特性集通信。 */
    rc = vn_status_write_checked(VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK,
                                 VIRTIO_STATUS_FEATURES_OK);
    if (rc != BANIX_OK) {
        kprintf("[virtio-net] FEATURES_OK was not accepted; refusing to continue\n");
        return rc;
    }

    return BANIX_OK;
}

/* legacy: BAR0 固定偏移; feature 只有 32 位, 没有 VERSION_1 */
static int vn_negotiate_legacy(void)
{
    int rc;

    vn_status_write(0u);
    {
        uint32_t i;
        for (i = 0; i < VIRTIO_NET_INIT_POLL_MAX; i++) {
            if (vn_status_read() == 0u)
                break;
        }
        if (vn_status_read() != 0u)
            return BANIX_ENOSYS;
    }

    rc = vn_status_write_checked(VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_ACKNOWLEDGE);
    if (rc != BANIX_OK)
        return rc;

    rc = vn_status_write_checked(VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER,
                                 VIRTIO_STATUS_DRIVER);
    if (rc != BANIX_OK)
        return rc;

    const uint32_t host = virtio_reg_read32(&g_dev.legacy, VIRTIO_LEGACY_HOST_FEATURES);
    if ((host & (uint32_t)VIRTIO_NET_F_MAC) == 0u) {
        kprintf("[virtio-net] legacy device does not offer VIRTIO_NET_F_MAC (features=0x%x)\n",
                (unsigned)host);
        return BANIX_ENOSYS;
    }

    vn_driver_features_write((uint64_t)VIRTIO_NET_F_MAC);

    /* 回读 guest features: 设备可能只保留它认识的位 */
    const uint32_t guest = virtio_reg_read32(&g_dev.legacy, VIRTIO_LEGACY_GUEST_FEATURES);
    if ((guest & (uint32_t)VIRTIO_NET_F_MAC) == 0u) {
        kprintf("[virtio-net] legacy driver features not latched (read 0x%x)\n", (unsigned)guest);
        return BANIX_ENOSYS;
    }

    g_dev.features = (uint64_t)VIRTIO_NET_F_MAC;
    return BANIX_OK;
}

/* ============================ 5. 队列建立 ============================ */

static bool vn_is_pow2(uint32_t v)
{
    return v != 0u && (v & (v - 1u)) == 0u;
}

/* 协商一个队列的项数; 成功返回 BANIX_OK 并把结果写进 qsize_out */
static int vn_negotiate_queue_size(uint16_t qsel, uint16_t *qsize_out)
{
    uint32_t num;

    if (g_dev.modern) {
        /* modern 队列是用 queue_select 选中的: 先选, 再读写那几个**固定**偏移的字段。
           顺序必须是"**先读设备给的最大项数, 再写我们协商的值**" —— 反过来读到的就是
           自己刚写进去的数, "协商"退化成自说自话。 */
        vn_queue_select(qsel);

        const uint16_t dev_max = virtio_reg_read16(&g_dev.common, VIRTIO_COMMON_QUEUE_SIZE);

        if (dev_max < 2u) {
            kprintf("[virtio-net] queue %u reports size %u (too small)\n", (unsigned)qsel, (unsigned)dev_max);
            return BANIX_ENOSYS;
        }

        num = dev_max;
        if (num > VIRTIO_NET_QUEUE_SIZE)
            num = VIRTIO_NET_QUEUE_SIZE;    /* modern: 我们只要 64 (环一页就够) */

        virtio_reg_write16(&g_dev.common, VIRTIO_COMMON_QUEUE_SIZE, (uint16_t)num);
        const uint16_t rb = virtio_reg_read16(&g_dev.common, VIRTIO_COMMON_QUEUE_SIZE);
        if (rb != (uint16_t)num) {
            kprintf("[virtio-net] queue %u size not accepted (wrote %u, read %u)\n",
                    (unsigned)qsel, (unsigned)num, (unsigned)rb);
            return BANIX_ENOSYS;
        }
    } else {
        /*
         * legacy 的队列大小是**设备定的**: QueueNum 只能读, 写它没有任何效果
         * (实测 QEMU: 写 64 回读 256 —— 上一版就是在这里栽的, 把 256 当成"设备拒绝了
         *  我们的 64"从而 ENOSYS, 网卡于是永远起不来)。Linux 的 legacy 路径同样是
         *  "先读设备的值, 再把同一个值写回去", 我们照做: 读 -> 校验 -> 回写。
         */
        virtio_reg_write16(&g_dev.legacy, VIRTIO_LEGACY_QUEUE_SELECT, qsel);

        const uint16_t dev_num = virtio_reg_read16(&g_dev.legacy, VIRTIO_LEGACY_QUEUE_NUM);
        if (!vn_is_pow2(dev_num) || dev_num < 2u || dev_num > VIRTIO_NET_MAX_QUEUE_SIZE) {
            kprintf("[virtio-net] legacy queue %u reports unusable size %u\n",
                    (unsigned)qsel, (unsigned)dev_num);
            return BANIX_ENOSYS;
        }

        num = dev_num;
        virtio_reg_write16(&g_dev.legacy, VIRTIO_LEGACY_QUEUE_NUM, (uint16_t)num);
    }

    if (num < 2u || num > VIRTIO_NET_MAX_QUEUE_SIZE)
        return BANIX_ENOSYS;

    *qsize_out = (uint16_t)num;
    return BANIX_OK;
}

/* 把队列的三个环上报给设备 (寄存器要**物理地址**) */
static int vn_queue_register(uint16_t qsel, const struct vn_queue *q)
{
    if (g_dev.modern) {
        vn_queue_select(qsel);

        virtio_reg_write64(&g_dev.common, VIRTIO_COMMON_QUEUE_DESC, q->ring_phys);
        virtio_reg_write64(&g_dev.common, VIRTIO_COMMON_QUEUE_AVAIL,
                           q->ring_phys + vn_avail_off(q->qsize));
        virtio_reg_write64(&g_dev.common, VIRTIO_COMMON_QUEUE_USED,
                           q->ring_phys + vn_used_off(q->qsize));

        const uint16_t noff = virtio_reg_read16(&g_dev.common, VIRTIO_COMMON_QUEUE_NOTIFY_OFF);

        virtio_reg_write16(&g_dev.common, VIRTIO_COMMON_QUEUE_ENABLE, 1u);
        const uint16_t en = virtio_reg_read16(&g_dev.common, VIRTIO_COMMON_QUEUE_ENABLE);
        if (en != 1u) {
            kprintf("[virtio-net] queue %u did not enable (read %u)\n", (unsigned)qsel, (unsigned)en);
            return BANIX_ENOSYS;
        }

        /* notify_off 是"每队列"的, 存回队列结构 */
        if (qsel == VIRTIO_NET_QUEUE_RX)
            g_dev.rx.notify_off = noff;
        else
            g_dev.tx.notify_off = noff;
    } else {
        virtio_reg_write16(&g_dev.legacy, VIRTIO_LEGACY_QUEUE_SELECT, qsel);
        virtio_reg_write16(&g_dev.legacy, VIRTIO_LEGACY_QUEUE_NUM, q->qsize);
        virtio_reg_write32(&g_dev.legacy, VIRTIO_LEGACY_QUEUE_PFN, (uint32_t)(q->ring_phys >> 12));
    }

    return BANIX_OK;
}

/* 协商队列尺寸 -> 按 qsize 分配环页 -> 按 nbuf 分配缓冲页 -> 上报设备 */
static int vn_queue_setup(struct vn_queue *q, uint16_t qsel, uint16_t buf_stride)
{
    int rc;

    rc = vn_negotiate_queue_size(qsel, &q->qsize);
    if (rc != BANIX_OK)
        return rc;

    /* 环结构: desc | avail | used 三段连续, 按实际协商到的 qsize 定大小。
       legacy 设备可能报 256 项, 那就需要 2 页 (4118 字节) —— 所以这里是按页数算的,
       不是写死 1 页。 */
    const uint64_t ring_pages = ((uint64_t)vn_ring_bytes(q->qsize) + 4095ull) / 4096ull;
    q->ring_phys = pmm_alloc_pages(ring_pages);
    if (q->ring_phys == 0u)
        return BANIX_ENOMEM;
    q->ring = (uint8_t *)vn_phys_to_virt(q->ring_phys);

    /* 缓冲区只要 nbuf 个 (<= VIRTIO_NET_QUEUE_SIZE): 描述符只用前 nbuf 个, 设备只可能
       返回我们发布过的 id, 所以环再大也不需要那么多缓冲。 */
    q->nbuf = (q->qsize < (uint16_t)VIRTIO_NET_QUEUE_SIZE)
            ? q->qsize : (uint16_t)VIRTIO_NET_QUEUE_SIZE;

    const uint64_t buf_pages = ((uint64_t)q->nbuf * (uint64_t)buf_stride + 4095ull) / 4096ull;
    q->buf_phys = pmm_alloc_pages(buf_pages);
    if (q->buf_phys == 0u)
        return BANIX_ENOMEM;
    q->buf = (uint8_t *)vn_phys_to_virt(q->buf_phys);

    q->buf_stride = buf_stride;
    q->last_avail = 0u;
    q->last_used = 0u;

    return vn_queue_register(qsel, q);
}

/* RX: 预填 nbuf 个 descriptor (WRITE), 一次挂进 avail */
static void vn_rx_fill(void)
{
    volatile struct vring_desc *d = vn_descs(&g_dev.rx);

    for (uint16_t i = 0; i < g_dev.rx.nbuf; i++) {
        d[i].addr  = g_dev.rx.buf_phys + (uint64_t)i * g_dev.rx.buf_stride;
        d[i].len   = VIRTIO_NET_RX_BUF_SIZE;
        d[i].flags = VRING_DESC_F_WRITE;
        d[i].next  = 0u;
        vn_avail_add(&g_dev.rx, i);
    }
}

static void vn_rx_requeue(uint16_t id)
{
    volatile struct vring_desc *d = vn_descs(&g_dev.rx);

    d[id].addr  = g_dev.rx.buf_phys + (uint64_t)id * g_dev.rx.buf_stride;
    d[id].len   = VIRTIO_NET_RX_BUF_SIZE;
    d[id].flags = VRING_DESC_F_WRITE;
    d[id].next  = 0u;
    vn_barrier();
    vn_avail_add(&g_dev.rx, id);
}

/* 消费所有已完成的 used 项 (TX 用它回收 descriptor) */
static void vn_reap_used(struct vn_queue *q)
{
    volatile uint16_t *uidx = vn_used_idx(q);
    volatile struct vring_used_elem *ur = vn_used_ring(q);

    while (q->last_used != *uidx) {
        const uint16_t slot = (uint16_t)(q->last_used % q->qsize);

        (void)ur[slot].id;    /* volatile 读: 确认 DMA 写入已经可见 */
        q->last_used = (uint16_t)(q->last_used + 1u);

        if (q == &g_dev.tx && g_dev.tx_inflight > 0u)
            g_dev.tx_inflight--;
    }
}

/* ============================ 6. 对外接口 ============================ */

bool virtio_net_ready(void)
{
    return g_dev.ready;
}

void virtio_net_get_mac(uint8_t mac[6])
{
    if (mac == NULL)
        return;

    for (uint32_t i = 0; i < 6u; i++)
        mac[i] = g_dev.ready ? g_dev.mac[i] : 0u;
}

int virtio_net_init(void)
{
    if (g_dev.ready)
        return BANIX_OK;

    uint32_t pci_index = 0u;
    bool     modern_hint = false;

    if (!vn_pci_find(&pci_index, &modern_hint)) {
        kprintf("[virtio-net] no virtio network device found on the PCI bus\n");
        return BANIX_ENOENT;
    }

    const struct pci_device *d = pci_device_at(pci_index);
    if (d == NULL)
        return BANIX_ENOENT;

    /* 队列环与缓冲页都要通过 HHDM 访问 (物理页 -> 虚拟地址的唯一途径) */
    if (!g_bootinfo.hhdm_available) {
        kprintf("[virtio-net] HHDM is not available; cannot map queue pages\n");
        return BANIX_EFAULT;
    }

    vn_reset_state();
    g_dev.pci_index = pci_index;

    /* modern capability 存在就按 modern 走 (transitional 设备: id 0x1000 + modern caps) */
    struct vn_caps caps;
    for (size_t i = 0; i < sizeof(caps); i++)
        ((uint8_t *)&caps)[i] = 0;

    const int ncaps = vn_scan_virtio_caps(d, &caps);
    const bool use_modern = modern_hint || caps.has_common;

    g_dev.modern = use_modern;

    int rc;

    if (use_modern) {
        if (!caps.has_common || !caps.has_notify) {
            kprintf("[virtio-net] modern device without COMMON/NOTIFY capability (found %d)\n", ncaps);
            return BANIX_EFAULT;
        }
        g_dev.common = caps.common;
        g_dev.notify = caps.notify;
        g_dev.device = caps.device;
        g_dev.notify_mult = caps.notify_mult;
        g_dev.hdr_len = VIRTIO_NET_HDR_LEN_MODERN;

        rc = vn_negotiate_modern();
    } else {
        if (d->bar_total < 1u || d->bars[0].kind == PCI_BAR_NONE || !d->bars[0].valid) {
            kprintf("[virtio-net] legacy device: BAR0 unusable\n");
            return BANIX_EFAULT;
        }
        if (!vn_region_from_bar(d, 0u, 0u, 0u, &g_dev.legacy)) {
            kprintf("[virtio-net] legacy device: cannot map BAR0\n");
            return BANIX_EFAULT;
        }
        g_dev.hdr_len = VIRTIO_NET_HDR_LEN_LEGACY;

        rc = vn_negotiate_legacy();
    }

    if (rc != BANIX_OK)
        return rc;

    /* MAC: modern 在 device cfg 的第 0..5 字节; legacy 在 BAR0 + 0x14 */
    if (g_dev.modern) {
        if (!g_dev.device.valid || g_dev.device.size < 6u) {
            kprintf("[virtio-net] DEVICE_CFG region missing or too small for a MAC\n");
            return BANIX_EFAULT;
        }
        for (uint32_t i = 0; i < 6u; i++)
            g_dev.mac[i] = virtio_reg_read8(&g_dev.device, i);
    } else {
        for (uint32_t i = 0; i < 6u; i++)
            g_dev.mac[i] = virtio_reg_read8(&g_dev.legacy, VIRTIO_LEGACY_DEVICE_CONFIG + i);
    }

    /* 队列: 环页数与缓冲页数都由 vn_queue_setup 按实际协商到的尺寸算 (legacy 可能报
       256 项 -> 环要 2 页; 缓冲只准备 min(qsize,64) 个)。TX 每个 descriptor 一个独立
       缓冲: 发送超时后 descriptor 仍被设备占用, 共用一个缓冲会让两次发送互相踩踏 ——
       那是最难复现的一类"偶发坏包"。 */
    rc = vn_queue_setup(&g_dev.rx, VIRTIO_NET_QUEUE_RX, VIRTIO_NET_RX_BUF_SIZE);
    if (rc != BANIX_OK)
        return rc;

    rc = vn_queue_setup(&g_dev.tx, VIRTIO_NET_QUEUE_TX, VIRTIO_NET_TX_BUF_SIZE);
    if (rc != BANIX_OK)
        return rc;

    g_dev.qsize = g_dev.rx.qsize;
    g_dev.tx_head = 0u;
    g_dev.tx_inflight = 0u;

    vn_rx_fill();

    /* RX 的 64 个缓冲是"设备可写"的: 挂进 avail 之后必须通知一次, 否则设备不知道
       有待填充的缓冲, 收包永远不会开始 (而且不会有任何报错, 只是静默收不到帧)。 */
    vn_notify(VIRTIO_NET_QUEUE_RX, g_dev.rx.notify_off);

    /* DRIVER_OK: 从这一刻起设备可以开始用队列 */
    const uint8_t st = (uint8_t)(vn_status_read() | VIRTIO_STATUS_DRIVER_OK);
    rc = vn_status_write_checked(st, VIRTIO_STATUS_DRIVER_OK);
    if (rc != BANIX_OK)
        return rc;

    g_dev.ready = true;

    kprintf("[virtio-net] ready (%s): queue=%u mac=%02x:%02x:%02x:%02x:%02x:%02x\n",
            g_dev.modern ? "modern" : "legacy",
            (unsigned)g_dev.qsize,
            (unsigned)g_dev.mac[0], (unsigned)g_dev.mac[1], (unsigned)g_dev.mac[2],
            (unsigned)g_dev.mac[3], (unsigned)g_dev.mac[4], (unsigned)g_dev.mac[5]);

    return BANIX_OK;
}

int virtio_net_send(const void *buf, size_t len)
{
    if (!g_dev.ready)
        return BANIX_ENOENT;
    if (buf == NULL || len == 0u)
        return BANIX_EINVAL;
    if (len > (size_t)VIRTIO_NET_MAX_FRAME)
        return BANIX_EMSGSIZE;

    const uint32_t total = (uint32_t)g_dev.hdr_len + (uint32_t)len;
    if (total > VIRTIO_NET_TX_BUF_SIZE)
        return BANIX_EMSGSIZE;

    struct vn_queue *tx = &g_dev.tx;

    /* 先回收已完成的, 腾出 descriptor */
    vn_reap_used(tx);

    /* 环满的判据是**缓冲**用完了, 不是环项数: 缓冲区只准备 nbuf 个 */
    if (g_dev.tx_inflight >= tx->nbuf)
        return BANIX_EAGAIN;   /* descriptor 环满 */

    const uint16_t idx = g_dev.tx_head;
    g_dev.tx_head = (uint16_t)((idx + 1u) % tx->nbuf);

    uint8_t *b = tx->buf + (uint32_t)idx * (uint32_t)tx->buf_stride;
    for (uint32_t k = 0; k < (uint32_t)g_dev.hdr_len; k++)
        b[k] = 0u;             /* 不协商任何 offload: 头部全 0 */
    vn_memcpy(b + g_dev.hdr_len, buf, len);

    volatile struct vring_desc *d = vn_descs(tx);
    d[idx].addr  = tx->buf_phys + (uint64_t)idx * tx->buf_stride;
    d[idx].len   = total;
    d[idx].flags = 0u;         /* 设备读 */
    d[idx].next  = 0u;
    vn_barrier();

    vn_avail_add(tx, idx);
    vn_notify(VIRTIO_NET_QUEUE_TX, tx->notify_off);
    g_dev.tx_inflight++;

    /* 轮询等设备消费这一个 descriptor —— 有界, 超时就把 descriptor 留在环上。
       每转一段就 vn_relax() 一次: 纯自旋会饿死 QEMU 的 TX bottom-half (见 vn_relax)。 */
    for (uint32_t i = 0; i < VIRTIO_NET_TX_POLL_MAX; i++) {
        if (*vn_used_idx(tx) != tx->last_used)
            break;
        vn_barrier();
        if ((i & 0xFFFu) == 0xFFFu)
            vn_relax();
    }

    if (*vn_used_idx(tx) == tx->last_used) {
        kprintf("[virtio-net] TX poll timed out after %u iterations\n",
                (unsigned)VIRTIO_NET_TX_POLL_MAX);
        return BANIX_EAGAIN;
    }

    vn_reap_used(tx);
    return BANIX_OK;
}

int virtio_net_recv(void *buf, size_t len)
{
    if (!g_dev.ready)
        return BANIX_ENOENT;
    if (buf == NULL || len == 0u)
        return BANIX_EINVAL;

    struct vn_queue *rx = &g_dev.rx;

    /* 有界探测: 默认只探一轮 (VIRTIO_NET_RECV_POLL_MAX), 没有就 EAGAIN, 绝不在这等帧 */
    bool have = false;
    for (uint32_t i = 0; i < VIRTIO_NET_RECV_POLL_MAX; i++) {
        if (*vn_used_idx(rx) != rx->last_used) {
            have = true;
            break;
        }
        vn_barrier();
    }
    if (!have)
        return BANIX_EAGAIN;

    volatile struct vring_used_elem *ur = vn_used_ring(rx);
    const uint16_t slot = (uint16_t)(rx->last_used % rx->qsize);
    const uint32_t id = ur[slot].id;
    const uint32_t used_len = ur[slot].len;
    rx->last_used = (uint16_t)(rx->last_used + 1u);

    /* 设备给的 id 越界 = 它不守约定, 这个 used 项直接丢掉, 不拿它当地址用 */
    if (id >= (uint32_t)rx->qsize) {
        kprintf("[virtio-net] device returned out-of-range descriptor id %u\n", (unsigned)id);
        return BANIX_EINVAL;
    }

    const uint8_t *src = rx->buf + id * (uint32_t)rx->buf_stride;
    const uint32_t payload = (used_len > (uint32_t)g_dev.hdr_len)
                           ? (used_len - (uint32_t)g_dev.hdr_len) : 0u;

    int rc;
    if (payload > len) {
        rc = BANIX_EMSGSIZE;   /* 帧比调用方缓冲大: 丢弃这一帧 */
    } else {
        vn_memcpy(buf, src + g_dev.hdr_len, payload);
        rc = (int)payload;
    }

    /* 无论交付成功与否, descriptor 都要还回 avail, 否则 RX 环会被吃干 */
    vn_rx_requeue((uint16_t)id);
    vn_notify(VIRTIO_NET_QUEUE_RX, rx->notify_off);

    return rc;
}
