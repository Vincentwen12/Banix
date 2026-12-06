/*
 * Banix — PCI 枚举 (阶段 6)。
 *
 * 用 legacy 0xCF8/0xCFC 配置空间访问枚举全部 bus/device/function, 解析 6 个 BAR
 * 并打印一张表。本文件**不**给任何设备装驱动, 也不分配 BAR 地址 —— 它只回答
 * "总线上有什么" 这一个问题, 供阶段 6 的 virtio-net / RTC 等驱动来查。
 *
 * 三条容易写错、这里刻意写对的规则:
 *   1. 多功能位 (header type bit7) **只在 function 0 有效**。先读 func 0 的
 *      header type, 才决定要不要展开 function 1..7; 非多功能设备只查 func 0。
 *   2. BAR 探测必须"写全 1 -> 回读 -> **把原始值写回**"。漏掉恢复写回会把设备
 *      的 BAR 改坏(地址窗口被设成 0xFFFFFFF0 之类的垃圾), 而且是静默的。
 *   3. 表满 / 畸形 BAR / 探测无结论一律只打印警告并跳过, 全文件零 panic。
 */

#include <kernel/pci.h>
#include <kernel/io.h>
#include <kernel/kprintf.h>

#define PCI_CONFIG_ADDRESS 0xCF8u
#define PCI_CONFIG_DATA    0xCFCu

/* BAR 位域 (PCI spec): 低 4 位是标志 */
#define PCI_BAR_IO_SPACE      0x00000001u  /* bit0: 1 = I/O 空间 */
#define PCI_BAR_IO_MASK       0xFFFFFFFCu  /* I/O: 地址占 31:2 */
#define PCI_BAR_MEM_MASK      0xFFFFFFF0u  /* memory: 地址占 31:4 */
#define PCI_BAR_MEM_TYPE_MASK 0x00000006u  /* bit2:1: 00 = 32 位, 10 = 64 位 */
#define PCI_BAR_MEM_TYPE_64   0x00000004u
#define PCI_BAR_MEM_PREFETCH  0x00000008u  /* bit3: prefetchable */

/* 多功能位 (header type 的 bit7) */
#define PCI_HEADER_MULTIFUNCTION 0x80u

static struct pci_device g_devices[PCI_MAX_DEVICES];
static uint32_t          g_device_count;

/* ------------------------------------------------------------------ */
/* 低层配置空间访问 (weak 定义: 见 pci.h 的说明, 宿主机测试会覆盖它)   */
/* ------------------------------------------------------------------ */

static uint32_t pci_config_address(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off)
{
    return 0x80000000u                          /* bit31: enable */
         | ((uint32_t)bus << 16)
         | ((uint32_t)(dev & 0x1Fu) << 11)
         | ((uint32_t)(func & 0x07u) << 8)
         | ((uint32_t)(off & 0xFCu));           /* dword 对齐 */
}

__attribute__((weak))
uint32_t pci_config_read32(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off)
{
    outl(PCI_CONFIG_ADDRESS, pci_config_address(bus, dev, func, off));
    return inl(PCI_CONFIG_DATA);
}

__attribute__((weak))
void pci_config_write32(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off, uint32_t value)
{
    outl(PCI_CONFIG_ADDRESS, pci_config_address(bus, dev, func, off));
    outl(PCI_CONFIG_DATA, value);
}

uint16_t pci_config_read16(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off)
{
    const uint32_t v = pci_config_read32(bus, dev, func, (uint8_t)(off & 0xFCu));
    return (uint16_t)(v >> ((off & 0x2u) * 8u));
}

uint8_t pci_config_read8(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off)
{
    const uint32_t v = pci_config_read32(bus, dev, func, (uint8_t)(off & 0xFCu));
    return (uint8_t)(v >> ((off & 0x3u) * 8u));
}

void pci_config_write16(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off, uint16_t value)
{
    const uint8_t  aligned = (uint8_t)(off & 0xFCu);
    const unsigned shift   = (off & 0x2u) * 8u;
    uint32_t v = pci_config_read32(bus, dev, func, aligned);
    v = (v & ~(0xFFFFu << shift)) | ((uint32_t)value << shift);
    pci_config_write32(bus, dev, func, aligned, v);
}

void pci_config_write8(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off, uint8_t value)
{
    const uint8_t  aligned = (uint8_t)(off & 0xFCu);
    const unsigned shift   = (off & 0x3u) * 8u;
    uint32_t v = pci_config_read32(bus, dev, func, aligned);
    v = (v & ~(0xFFu << shift)) | ((uint32_t)value << shift);
    pci_config_write32(bus, dev, func, aligned, v);
}

/* ------------------------------------------------------------------ */
/* BAR 探测                                                            */
/* ------------------------------------------------------------------ */

/*
 * 由"写全 1 后的回读值"求窗口大小: 取**最低置位**。
 *
 * 不能用 ~mask + 1: I/O BAR 的高 16 位是硬编码读 0 的, 取反后那些位变成 1,
 * 加一就进位成一个 4 GiB 量级的假大小。最低置位法对 memory32 / memory64 / I/O
 * 三种形态都成立 (Linux 的 pci_size() 用的就是这个)。
 */
static uint64_t bar_size_from_mask(uint64_t mask)
{
    if (mask == 0)
        return 0;
    return mask & (~mask + 1u);
}

/*
 * 各 header type 实际存在的 BAR 个数。
 * 桥 (01h) 的 0x18 起是总线号/内存窗口寄存器, 普通设备才是 BAR2..BAR5 ——
 * 不区分就会把桥的配置寄存器当成 BAR 写全 1 去探测, 把设备配置改坏。
 */
static uint32_t bar_total_for_header(uint8_t header_type)
{
    switch (header_type & 0x7Fu) {
    case 0x00u: return 6u;   /* 普通设备 */
    case 0x01u: return 2u;   /* PCI-to-PCI 桥: BAR0/BAR1 */
    case 0x02u: return 1u;   /* CardBus 桥: BAR0 */
    default:    return 0u;   /* 未知 header type: 一个 BAR 寄存器都不碰 */
    }
}

static void pci_bars_clear(struct pci_device *d)
{
    for (uint32_t i = 0; i < PCI_BAR_COUNT; i++) {
        d->bars[i].raw = 0;
        d->bars[i].base = 0;
        d->bars[i].size = 0;
        d->bars[i].kind = PCI_BAR_NONE;
        d->bars[i].prefetchable = false;
        d->bars[i].valid = false;
    }
}

static void pci_probe_bars(struct pci_device *d)
{
    const uint32_t total = bar_total_for_header(d->header_type);
    d->bar_total = (uint8_t)total;

    if (total == 0)
        return;

    /*
     * 探测期间先关掉本设备的 I/O 与 memory 译码: BAR 里会短暂出现 0xFFFFFFFF,
     * 译码若还开着, 设备会拿这个非法窗口去响应总线访问。固件(OVMF)很可能已经
     * 把译码打开了, 所以这一步不是多余的。探测完原样写回 —— 连 command 寄存器
     * 的其它位都不动。
     */
    const uint16_t cmd = pci_config_read16(d->bus, d->device, d->function, PCI_CFG_COMMAND);
    pci_config_write16(d->bus, d->device, d->function, PCI_CFG_COMMAND,
                       (uint16_t)(cmd & (uint16_t)~(PCI_COMMAND_IO | PCI_COMMAND_MEMORY)));

    for (uint32_t i = 0; i < total; i++) {
        const uint8_t  off = (uint8_t)(PCI_CFG_BAR0 + i * 4u);
        struct pci_bar *bar = &d->bars[i];

        const uint32_t raw_lo = pci_config_read32(d->bus, d->device, d->function, off);

        /* 写全 1 -> 回读 -> 立刻恢复原始值 (下面每个分支都不再需要操心恢复) */
        pci_config_write32(d->bus, d->device, d->function, off, 0xFFFFFFFFu);
        const uint32_t max_lo = pci_config_read32(d->bus, d->device, d->function, off);
        pci_config_write32(d->bus, d->device, d->function, off, raw_lo);

        bar->raw = raw_lo;

        /*
         * 全 0 (未实现) / 回读全 1 (完全可写, 探测无结论) / 两者都 0:
         * 一律按"没有这个 BAR"安全跳过, kind 保持 PCI_BAR_NONE。
         */
        if (raw_lo == 0xFFFFFFFFu || max_lo == 0xFFFFFFFFu ||
            (raw_lo == 0u && max_lo == 0u))
            continue;

        /*
         * 类型标志位是硬编码的, 所以 raw == 0 (固件没分配地址) 的已实现 BAR 只能
         * 靠回读值来判断是 I/O 还是 memory。
         */
        const uint32_t flags = (raw_lo != 0u) ? raw_lo : max_lo;

        if (flags & PCI_BAR_IO_SPACE) {
            bar->kind = PCI_BAR_IO;
            bar->base = (uint64_t)(raw_lo & PCI_BAR_IO_MASK);
            bar->size = bar_size_from_mask((uint64_t)(max_lo & PCI_BAR_IO_MASK));
            bar->prefetchable = false;
        } else if ((flags & PCI_BAR_MEM_TYPE_MASK) == PCI_BAR_MEM_TYPE_64) {
            /* 64 位内存 BAR: 高 32 位在下一个槽, 必须一起探测并一起恢复 */
            if (i + 1u >= total)
                continue;                       /* 畸形: 64 位 BAR 落到了最后一个槽 */

            const uint8_t  off_hi = (uint8_t)(off + 4u);
            const uint32_t raw_hi = pci_config_read32(d->bus, d->device, d->function, off_hi);
            pci_config_write32(d->bus, d->device, d->function, off_hi, 0xFFFFFFFFu);
            const uint32_t max_hi = pci_config_read32(d->bus, d->device, d->function, off_hi);
            pci_config_write32(d->bus, d->device, d->function, off_hi, raw_hi);

            bar->kind = PCI_BAR_MEM64;
            bar->base = ((uint64_t)raw_hi << 32) | (uint64_t)(raw_lo & PCI_BAR_MEM_MASK);
            bar->size = bar_size_from_mask(((uint64_t)max_hi << 32) |
                                           (uint64_t)(max_lo & PCI_BAR_MEM_MASK));
            bar->prefetchable = (flags & PCI_BAR_MEM_PREFETCH) != 0u;
            bar->valid = (bar->base != 0u && bar->size != 0u);

            /*
             * 高半部分是同一个 BAR 的一部分, 用一个 kind = NONE 的占位记下它的
             * raw 值, 免得使用方把它当成"第 7 个 BAR"。
             */
            struct pci_bar *hi = &d->bars[i + 1u];
            hi->raw = raw_hi;
            hi->kind = PCI_BAR_NONE;
            hi->prefetchable = false;
            hi->valid = false;

            i++;                                /* 跳过被 64 位 BAR 占用的槽 */
            continue;
        } else {
            bar->kind = PCI_BAR_MEM32;
            bar->base = (uint64_t)(raw_lo & PCI_BAR_MEM_MASK);
            bar->size = bar_size_from_mask((uint64_t)(max_lo & PCI_BAR_MEM_MASK));
            bar->prefetchable = (flags & PCI_BAR_MEM_PREFETCH) != 0u;
        }

        bar->valid = (bar->base != 0u && bar->size != 0u);
    }

    /* 恢复 command 寄存器 (关掉的那两位原样打开, 其它位从头到尾没动过) */
    pci_config_write16(d->bus, d->device, d->function, PCI_CFG_COMMAND, cmd);
}

/* ------------------------------------------------------------------ */
/* 枚举与打印                                                          */
/* ------------------------------------------------------------------ */

/*
 * 该功能是否存在。
 *   0xFFFF = PCI spec 规定的"没有设备";
 *   0x0000 也当作没有: 没有任何合法设备使用 vendor id 0x0000, 而未初始化/链路
 *   未训练的槽位常回读全 0 (Linux 同样把两者都视为"不响应")。
 */
static bool pci_function_present(uint8_t bus, uint8_t dev, uint8_t func)
{
    const uint16_t vendor = pci_config_read16(bus, dev, func, PCI_CFG_VENDOR_ID);
    return vendor != PCI_NO_VENDOR && vendor != 0x0000u;
}

static void pci_read_device(struct pci_device *d, uint8_t bus, uint8_t dev, uint8_t func)
{
    d->bus         = bus;
    d->device      = dev;
    d->function    = func;
    d->vendor_id   = pci_config_read16(bus, dev, func, PCI_CFG_VENDOR_ID);
    d->device_id   = pci_config_read16(bus, dev, func, PCI_CFG_DEVICE_ID);
    d->revision    = pci_config_read8(bus, dev, func, PCI_CFG_REVISION);
    d->prog_if     = pci_config_read8(bus, dev, func, PCI_CFG_PROG_IF);
    d->subclass    = pci_config_read8(bus, dev, func, PCI_CFG_SUBCLASS);
    d->class_code  = pci_config_read8(bus, dev, func, PCI_CFG_CLASS);
    d->header_type = pci_config_read8(bus, dev, func, PCI_CFG_HEADER_TYPE);
    d->multifunction = (d->header_type & PCI_HEADER_MULTIFUNCTION) != 0u;
    d->bar_total   = 0;

    pci_bars_clear(d);
    pci_probe_bars(d);
}

static void pci_print_bar(uint32_t index, const struct pci_bar *b)
{
    if (b->kind == PCI_BAR_NONE)
        return;

    kprintf(" bar%u=", (unsigned)index);
    switch (b->kind) {
    case PCI_BAR_IO:
        kprintf("io@0x%llx", (unsigned long long)b->base);
        break;
    case PCI_BAR_MEM32:
        kprintf("mem32@0x%llx", (unsigned long long)b->base);
        break;
    case PCI_BAR_MEM64:
        kprintf("mem64@0x%llx", (unsigned long long)b->base);
        break;
    default:
        break;
    }
    kprintf(" sz=0x%llx", (unsigned long long)b->size);
    if (b->prefetchable)
        kprintf(" pf");
    if (!b->valid)
        kprintf(" unassigned");
}

static void pci_print_device(const struct pci_device *d)
{
    kprintf("[pci] %02x:%02x.%x class=%02x:%02x progif=%02x vendor=%04x device=%04x",
            (unsigned)d->bus, (unsigned)d->device, (unsigned)d->function,
            (unsigned)d->class_code, (unsigned)d->subclass, (unsigned)d->prog_if,
            (unsigned)d->vendor_id, (unsigned)d->device_id);

    for (uint32_t i = 0; i < d->bar_total && i < PCI_BAR_COUNT; i++)
        pci_print_bar(i, &d->bars[i]);

    kprintf("\n");
}

void pci_init(void)
{
    g_device_count = 0;

    bool full = false;

    for (uint32_t bus = 0; bus < 256u && !full; bus++) {
        for (uint32_t dev = 0; dev < 32u && !full; dev++) {
            const uint8_t b = (uint8_t)bus;
            const uint8_t d = (uint8_t)dev;

            /* 功能 0 不存在 -> 整个设备不存在 */
            if (!pci_function_present(b, d, 0u))
                continue;

            /*
             * 多功能位只在 function 0 的 header type 里有效: 先读 func 0, 再决定
             * 是否展开 1..7。非多功能设备只查 function 0。
             */
            const uint8_t header = pci_config_read8(b, d, 0u, PCI_CFG_HEADER_TYPE);
            const uint8_t funcs  = (header & PCI_HEADER_MULTIFUNCTION) ? 8u : 1u;

            for (uint8_t func = 0; func < funcs; func++) {
                if (func != 0u && !pci_function_present(b, d, func))
                    continue;                   /* 该功能不存在 */

                if (g_device_count >= PCI_MAX_DEVICES) {
                    kprintf("[pci] warning: device table full (%u), enumeration stopped\n",
                            (unsigned)PCI_MAX_DEVICES);
                    full = true;
                    break;
                }

                struct pci_device *slot = &g_devices[g_device_count];
                pci_read_device(slot, b, d, func);
                pci_print_device(slot);
                g_device_count++;
            }
        }
    }

    kprintf("[pci] total %u device(s)\n", (unsigned)g_device_count);
}

uint32_t pci_device_count(void)
{
    return g_device_count;
}

const struct pci_device *pci_device_at(uint32_t index)
{
    if (index >= g_device_count)
        return NULL;
    return &g_devices[index];
}

uint32_t pci_find_class(uint8_t class_code, uint8_t subclass)
{
    for (uint32_t i = 0; i < g_device_count; i++) {
        if (g_devices[i].class_code == class_code && g_devices[i].subclass == subclass)
            return i;
    }
    return PCI_DEVICE_NOT_FOUND;
}

uint32_t pci_find_class_progif(uint8_t class_code, uint8_t subclass, uint8_t prog_if)
{
    for (uint32_t i = 0; i < g_device_count; i++) {
        if (g_devices[i].class_code == class_code &&
            g_devices[i].subclass == subclass &&
            g_devices[i].prog_if == prog_if)
            return i;
    }
    return PCI_DEVICE_NOT_FOUND;
}

uint32_t pci_find_device(uint16_t vendor_id, uint16_t device_id)
{
    for (uint32_t i = 0; i < g_device_count; i++) {
        if (g_devices[i].vendor_id == vendor_id && g_devices[i].device_id == device_id)
            return i;
    }
    return PCI_DEVICE_NOT_FOUND;
}
