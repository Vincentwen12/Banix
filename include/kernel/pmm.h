#ifndef BANIX_KERNEL_PMM_H
#define BANIX_KERNEL_PMM_H

#include <stddef.h>
#include <stdint.h>

/*
 * Banix — 物理内存分配器 (bitmap, 1 位 = 1 页 = 4 KiB)。
 *
 * 接口已冻结 (阶段 2 验收按此调用, 签名不得改)。
 *
 * 时序: bootinfo_init() 之后、任何 pmm_alloc_* 之前调用一次 pmm_init()。
 * pmm_init() 依赖 g_bootinfo.memmap_entries (Limine 条目指针数组) 与
 * g_bootinfo.hhdm_offset。
 *
 * 地址约定: 所有 phys 参数/返回值都是**物理地址**且 4 KiB 对齐。
 * 分配返回 0 表示失败 —— 物理页 0 被永久保留, 因此 0 永远不是合法页。
 */

/*
 * pmm_stats 的语义 (供验收做精确泄漏判定):
 *   total_pages    = pmm_highest_usable_phys() / 4096  (= 位图覆盖的页数)
 *   used_pages     = 当前位图里"已用"的页数 (始终等于 total_pages - free_pages)
 *   free_pages     = 当前可分配的页数; 每次成功分配精确减少 n, 每次成功释放
 *                    精确增加 n。调用方可以在 alloc/free 前后逐次比对它来
 *                    判定泄漏 (不变量: free + used == total)。
 *   reserved_pages = pmm_init() 结束时"永久保留、永不可分配"的页数,
 *                    init 之后是常量。它包含: 页 0、整个内核镜像物理跨度、
 *                    位图自身、以及 [0, total_pages) 内所有非 USABLE 的 memmap 区间。
 *                    因此恒有 used_pages == reserved_pages + 当前在外的分配页数。
 *                    (可以用它区分"内核/固件占的" 与 "调用方泄漏的"。)
 *
 * 注意: total_pages 只覆盖 USABLE RAM, 不覆盖 MMIO 空洞 (QEMU 的 64 位 PCI
 * aperture 之类)。那些页永不可分配, 不需要位图里的位, 也就不计入 total。
 */
struct pmm_stats {
    uint64_t total_pages;
    uint64_t used_pages;
    uint64_t free_pages;
    uint64_t reserved_pages;
};

/* 初始化位图分配器。memmap 缺失/放不下位图时 panic (绝不静默降级)。
   重复调用是显式的 no-op (打印一行警告后返回), 不会破坏已有状态。 */
void pmm_init(void);

/* 分配 1 页。返回物理地址, 内容已清零; 失败返回 0。 */
uint64_t pmm_alloc_page(void);

/* 分配连续 n 页 (first-fit)。返回起始物理地址, 全部已清零; 失败返回 0。
   n == 0 返回 0。 */
uint64_t pmm_alloc_pages(uint64_t n);

/* 释放 1 页。非法地址 (未对齐 / 越界 / 非 USABLE / 永久保留页) 或重复释放
   一律安全忽略 (不会破坏内核与位图)。 */
void pmm_free_page(uint64_t phys);

/* 释放从 phys 开始的连续 n 页。 */
void pmm_free_pages(uint64_t phys, uint64_t n);

/* 读取统计。out == NULL 时安全忽略。 */
void pmm_stats(struct pmm_stats *out);

/* 地址空间最高页尾 (页对齐物理地址, 非硬编码值): 遍历**所有** memmap 条目,
   含被 clamp 的溢出条目与 MMIO 空洞。语义是"地址空间到哪为止";
   **不是**位图覆盖范围, 也不决定 total_pages。
   未调用 pmm_init() 时返回 0 —— kheap/paging 用它当"PMM 已初始化"的探针。 */
uint64_t pmm_highest_phys(void);

/* 最高可用 RAM 尾 (页对齐物理地址): 只看 LIMINE_MEMMAP_USABLE 条目。
   位图规模与 pmm_stats.total_pages 以它为界 (512 MiB 机器 ≈ 0x20000000,
   MMIO 空洞不会把它撑大)。供 mm-paging 把 HHDM 收敛到
   max(4 GiB, pmm_highest_usable_phys())。
   base+length 溢出的坏条目被排除 (不可表示的区间不算可管理 RAM);
   未调用 pmm_init() 时返回 0。 */
uint64_t pmm_highest_usable_phys(void);

/* 位图所在物理地址 (4 KiB 对齐)。 */
uint64_t pmm_bitmap_phys(void);

/* 位图字节数 = ceil(total_pages / 8), total_pages = pmm_highest_usable_phys()/4096。
   512 MiB 可用 RAM -> 16384 字节 (16 KiB)。 */
size_t pmm_bitmap_bytes(void);

#endif /* BANIX_KERNEL_PMM_H */
