#ifndef BANIX_KERNEL_PCI_H
#define BANIX_KERNEL_PCI_H

/*
 * ============================ PCI (阶段 6) ============================
 *
 * legacy 0xCF8/0xCFC 配置空间访问 + 全总线枚举 + BAR 解析。
 *
 * 设计原则:
 *   - 只做**枚举与描述**: 不认识任何设备, 不给任何设备装驱动。
 *     没有驱动的设备只打印一行, 这是常态, 不是错误 —— 全文件零 panic。
 *   - 表满、畸形 BAR、探测无结论, 一律只打警告并跳过。
 *   - 配置空间访问只走 pci_config_read32/write32 这一层 (d16/d8/w16/w8 都经由
 *     这两个函数); 其余代码一律不碰 0xCF8/0xCFC 端口。
 * ====================================================================
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PCI_MAX_DEVICES      64u          /* 静态表容量; 满了打警告并停止枚举 */
#define PCI_BAR_COUNT        6u           /* 32 位 BAR 槽位数 (64 位 BAR 占两个槽) */
#define PCI_DEVICE_NOT_FOUND 0xFFFFFFFFu  /* pci_find_* 的"没找到"返回值 */
#define PCI_NO_VENDOR        0xFFFFu      /* 回读 0xFFFF = 该功能不存在; 0x0000 同样按不存在处理 */

/* 常用 class code (驱动按需使用; 只列阶段 6 会碰到的那些) */
#define PCI_CLASS_STORAGE       0x01u
#define PCI_CLASS_NETWORK       0x02u
#define PCI_CLASS_DISPLAY       0x03u
#define PCI_CLASS_BRIDGE        0x06u
#define PCI_CLASS_SERIAL_BUS    0x0Cu

/* 标准配置空间寄存器偏移 (header type 00h; 类型无关的那几个) */
#define PCI_CFG_VENDOR_ID       0x00u
#define PCI_CFG_DEVICE_ID       0x02u
#define PCI_CFG_COMMAND         0x04u
#define PCI_CFG_STATUS          0x06u
#define PCI_CFG_REVISION        0x08u
#define PCI_CFG_PROG_IF         0x09u
#define PCI_CFG_SUBCLASS        0x0Au
#define PCI_CFG_CLASS           0x0Bu
#define PCI_CFG_HEADER_TYPE     0x0Eu
#define PCI_CFG_BAR0            0x10u

/* command 寄存器里本模块关心的两位 */
#define PCI_COMMAND_IO          0x0001u
#define PCI_COMMAND_MEMORY      0x0002u
#define PCI_COMMAND_BUS_MASTER  0x0004u

/*
 * BAR 类型。
 *   NONE  = 未实现 / 全 0 / 全 1 / 探测无结论 —— 一律当作"没有这个 BAR"。
 *   IO    = I/O 空间 (低 2 位; bit0 = 1)
 *   MEM32 = 32 位内存 BAR
 *   MEM64 = 64 位内存 BAR (base/size 已按低高两个 dword 合成)
 */
enum pci_bar_kind {
    PCI_BAR_NONE  = 0,
    PCI_BAR_IO    = 1,
    PCI_BAR_MEM32 = 2,
    PCI_BAR_MEM64 = 3
};

struct pci_bar {
    uint32_t raw;           /* 配置空间里的原始值 (标志位未屏蔽), 供诊断 */
    uint64_t base;          /* 基址 (标志位已屏蔽) */
    uint64_t size;          /* 探测出的窗口大小 (字节); 0 = 未知 */
    uint8_t  kind;          /* enum pci_bar_kind */
    bool     prefetchable;  /* memory BAR 的 bit3 */
    /*
     * true = base != 0 且 size != 0, 驱动可以直接用。
     * false 且 kind != NONE 表示"BAR 存在但没被固件分配地址"(base == 0) ——
     * 阶段 6 不做 BAR 重分配, 这种情况驱动应当放弃这个设备。
     */
    bool     valid;
};

struct pci_device {
    uint8_t  bus, device, function;

    uint16_t vendor_id, device_id;
    uint8_t  revision;
    uint8_t  class_code, subclass, prog_if;

    uint8_t  header_type;     /* 完整字节, 含 bit7 = multifunction */
    bool     multifunction;
    /*
     * 本 header type 实际存在的 BAR 个数:
     *   00h (普通设备) = 6, 01h (PCI-to-PCI 桥) = 2, 02h (CardBus) = 1, 其它 = 0。
     * 只看前 bar_total 个 bars[] 有效 —— 桥的 0x18 之后是总线号/窗口寄存器,
     * 当成 BAR 去探测会把设备配置写坏。
     */
    uint8_t     bar_total;
    struct pci_bar bars[PCI_BAR_COUNT];
};

/* ------------------------- 低层配置空间访问 -------------------------
 * 两个 write32/read32 在 pci.c 里是 **weak** 定义: 内核里没有别的定义, 用的就是
 * 真实的 0xCF8/0xCFC; 宿主机单元测试可以提供一个强符号换成假配置空间, 从而在
 * 不碰硬件的情况下验证枚举与 BAR 解析的全部逻辑。
 * d16/d8/w16/w8 都经由 read32/write32 实现, 所以覆盖这两个就够。
 */
uint32_t pci_config_read32 (uint8_t bus, uint8_t dev, uint8_t func, uint8_t off);
uint16_t pci_config_read16 (uint8_t bus, uint8_t dev, uint8_t func, uint8_t off);
uint8_t  pci_config_read8  (uint8_t bus, uint8_t dev, uint8_t func, uint8_t off);
void     pci_config_write32(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off, uint32_t value);
void     pci_config_write16(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off, uint16_t value);
void     pci_config_write8 (uint8_t bus, uint8_t dev, uint8_t func, uint8_t off, uint8_t  value);

/* ------------------------------ 枚举 ------------------------------ */

/*
 * 枚举 bus 0..255 / device 0..31 / function 0..7 (功能只在 function 0 的
 * header type bit7 置位时才展开), 每个设备打印一行:
 *     [pci] 00:1f.2 class=01:06 progif=01 vendor=8086 device=29c0 bar0=io@0xc040 sz=0x10
 * 最后打印一行 `[pci] total N device(s)`。
 * 可以重复调用: 每次都会清表重扫。
 */
void pci_init(void);

uint32_t pci_device_count(void);

/* 表下标取设备; 越界返回 NULL。指针指向静态表, 生命周期 = 程序。 */
const struct pci_device *pci_device_at(uint32_t index);

/* 按 class/subclass 找第一个匹配设备; 返回表下标, 找不到 = PCI_DEVICE_NOT_FOUND */
uint32_t pci_find_class(uint8_t class_code, uint8_t subclass);

/* 同上, 但要求 prog_if 也相等 (区分同一 class 下的不同编程接口) */
uint32_t pci_find_class_progif(uint8_t class_code, uint8_t subclass, uint8_t prog_if);

/* 按 vendor/device id 找第一个匹配设备 (virtio legacy: 1AF4/1000 等) */
uint32_t pci_find_device(uint16_t vendor_id, uint16_t device_id);

/* 便捷包装: 直接拿设备指针, 找不到返回 NULL。 */
static inline const struct pci_device *pci_find_class_dev(uint8_t class_code,
                                                          uint8_t subclass)
{
    uint32_t i = pci_find_class(class_code, subclass);
    return (i == PCI_DEVICE_NOT_FOUND) ? NULL : pci_device_at(i);
}

#endif /* BANIX_KERNEL_PCI_H */
