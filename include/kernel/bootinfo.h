#ifndef BANIX_KERNEL_BOOTINFO_H
#define BANIX_KERNEL_BOOTINFO_H

/*
 * Banix — Limine 启动信息采集。
 *
 * 接口已冻结: kmain.c 按这里的签名调用。
 *
 * 用法:
 *     bootinfo_init();   校验 base revision, 取出所有 response, 拷进 g_bootinfo
 *     bootinfo_dump();   把 g_bootinfo 打印到 console (串口+帧缓冲)
 *
 * 时序约束: bootinfo_init() 必须在 kmain 里尽可能早调用 —— 所有 Limine
 * response 都指向 bootloader 可回收内存, 阶段 0/1 期间有效, 之后会被覆盖。
 */

#include <stdbool.h>
#include <stdint.h>

/*
 * 内存映射条目类型定义在 <limine.h>。这里只做前置声明: bootinfo.h 保持对
 * Limine 协议头的零依赖; 需要解引用条目 (e->base/e->type/...) 的使用方
 * (如 src/kernel/mm/pmm.c) 自行 include <limine.h>。
 */
struct limine_memmap_entry;
struct limine_file;

struct boot_info {
    /* base revision: 请求的值, 以及 Limine 是否支持它 (不支持时 init 直接 panic) */
    uint64_t base_revision;
    bool     base_revision_ok;

    /* bootloader 自报信息; response 缺失时为 "unknown" / "" (绝不为 NULL) */
    const char *bootloader_name;
    const char *bootloader_version;
    const char *cmdline;

    bool     firmware_type_available;
    uint64_t firmware_type;            /* LIMINE_FIRMWARE_TYPE_* */

    bool     hhdm_available;
    uint64_t hhdm_offset;              /* 物理地址 -> 虚拟地址 的固定偏移 */

    bool     fb_available;
    uint64_t fb_count;                 /* framebuffer 个数 */
    void    *fb_address;               /* 第 0 个 framebuffer 的地址 */
    uint64_t fb_width;
    uint64_t fb_height;
    uint64_t fb_pitch;
    uint16_t fb_bpp;
    uint8_t  fb_memory_model;
    uint8_t  fb_red_mask_size;
    uint8_t  fb_red_mask_shift;
    uint8_t  fb_green_mask_size;
    uint8_t  fb_green_mask_shift;
    uint8_t  fb_blue_mask_size;
    uint8_t  fb_blue_mask_shift;

    bool     memmap_available;
    uint64_t memmap_entry_count;
    uint64_t memmap_usable_bytes;      /* 所有 LIMINE_MEMMAP_USABLE 条目 length 之和 */

    bool     rsdp_available;
    void    *rsdp_address;             /* base revision 6: 已是 HHDM 虚拟地址 */

    bool     exec_addr_available;
    uint64_t exec_physical_base;
    uint64_t exec_virtual_base;

    bool    date_available;
    int64_t date_at_boot;              /* Unix 时间戳, 单位秒 */

    /*
     * Limine memmap 条目指针数组 (即 memmap_response->entries 本身),
     * 元素个数 = memmap_entry_count。memmap_available 为 false 时是 NULL。
     * 阶段 2 的 PMM 靠它区分 LIMINE_MEMMAP_USABLE 区间, 阶段 1 只暴露了计数。
     *
     * !! 位置约定: 从 memmap_entries 起的字段一律**追加**在既有字段之后,
     * 绝不插进上面的字段组。理由: 不改动任何既有字段的偏移 —— 并行开发期
     * 其他模块可能用旧头文件编译出目标文件, 偏移一变就会读错内存。
     *
     * 条目数组与条目本身都指向 bootloader 可回收内存, 生命周期与其他 Limine
     * 指针字段 (bootloader_name / cmdline / rsdp_address) 一致。
     */
    const struct limine_memmap_entry **memmap_entries;

    /*
     * Limine 模块列表 (limine.conf 的 module_path)。modules 就是
     * module_response->modules 本身 (struct limine_file **), 元素个数 =
     * module_count。没有模块时 modules_available = false / count = 0 / NULL,
     * 这是一种正常情况, 不是错误 (阶段 0-3 的镜像里就没有模块)。
     *
     * modules[i]->path 是配置文件里那条 module_path 的路径字符串 (完整 path;
     * 视 Limine 版本可能带 "boot():/..." 卷前缀), modules[i]->address / size
     * 是该文件在内存中的地址与字节数。阶段 4 的 init_proc.c 按 path 的**后缀**
     * (init.elf) 匹配要装载的用户程序。
     *
     * 同样指向 bootloader 可回收内存, 生命周期与其他 Limine 指针字段一致。
     */
    bool     modules_available;
    uint64_t module_count;
    struct limine_file **modules;
};

/* 全局实例, 定义在 .bss (src/kernel/bootinfo.c)。 */
extern struct boot_info g_bootinfo;

void bootinfo_init(void);
void bootinfo_dump(void);

#endif /* BANIX_KERNEL_BOOTINFO_H */
