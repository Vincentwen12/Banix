#ifndef BANIX_KERNEL_PAGING_H
#define BANIX_KERNEL_PAGING_H

#include <stdint.h>

/*
 * Banix — 内核页表重建 (4 级分页) 与 HHDM (阶段 2)
 *
 * 接口已冻结 (阶段 2 验收按此调用, 签名不得改)。
 *
 * 时序: pmm_init() 之后、任何依赖"内核虚拟地址仍然可执行"的代码之前调用一次
 * paging_init()。它会:
 *   1. 用 pmm 取的页建一棵全新的 4 级页表;
 *   2. 把 [exec_virtual_base, +span) 用 **4 KiB 精确页**映射到 exec_physical_base
 *      (内核物理基址不是 2 MiB 对齐, 大页表达不了这个映射, 见 paging.c 顶部注释);
 *   3. 建 HHDM (2 MiB 大页, 前提 hhdm_offset % 2 MiB == 0; 否则退回 4 KiB 页);
 *   4. **切 CR3 之前**用新表做 5 项软件走表自检, 任一不符只打印后 panic;
 *   5. 通过后 write_cr3() 并回读确认。
 *
 * 地址约定: translate/virt_to_phys 返回**物理**地址; phys_to_virt 返回 HHDM
 * 虚拟地址。未映射的虚拟地址一律翻译成 0 —— 物理页 0 永远不合法, 所以 0 是
 * 无歧义的"未映射"。
 */

/* 见上。返回后 CR3 已指向新表。重复调用是显式 no-op (打印警告后返回)。 */
void paging_init(void);

/* 软件走表翻译。未映射 / 非规范地址返回 0。任何上下文可安全调用, 不取锁。 */
uint64_t paging_translate(uint64_t virt);

/* HHDM: 物理地址 -> 虚拟地址 (pa + hhdm_offset)。不查表, 不做合法性检查。 */
uint64_t paging_phys_to_virt(uint64_t phys);

/* paging_translate 的同义词: 虚拟地址 -> 物理地址, 未映射返回 0。 */
uint64_t paging_virt_to_phys(uint64_t virt);

/* 当前生效的页表根物理地址 (CR3 的值, 已去掉 PCID 低 12 位)。 */
uint64_t paging_get_cr3(void);

/* HHDM 覆盖的字节数: 覆盖 [hhdm_offset, hhdm_offset + limit)。 */
uint64_t paging_hhdm_limit(void);

/* 内核镜像的物理基址 (== g_bootinfo.exec_physical_base) 与虚拟跨度 (字节)。 */
uint64_t paging_kernel_phys(void);
uint64_t paging_kernel_span(void);

/* ===========================================================================
 * 阶段 4 追加: 任意地址空间上的映射原语 + 内核根表 (供 vspace.c / elf.c 使用)
 * ===========================================================================
 * 设计要点: 这几个函数都接收**目标 PML4 的物理地址**, 而不是隐含"当前 CR3"。
 * 这是为了 exec: 必须能先在**新**地址空间里把程序装好, 全部成功之后才切过去;
 * 失败时旧地址空间毫发无损 (也就是不会有"换到一半发现段坏了"的处境)。
 */

#define PTE_PRESENT  (1ull << 0)
#define PTE_WRITE    (1ull << 1)
#define PTE_USER     (1ull << 2)
#define PTE_PWT      (1ull << 3)
#define PTE_PCD      (1ull << 4)
#define PTE_ACCESSED (1ull << 5)
#define PTE_DIRTY    (1ull << 6)
#define PTE_NX       (1ull << 63)

/* paging_init() 建的那棵内核根表的物理地址。所有用户地址空间都以它为模板。 */
uint64_t paging_kernel_pml4_phys(void);

/*
 * 把 src 的 PML4[256..511] (内核高半区: HHDM + 内核镜像) 复制到 dst。
 *
 * 各进程**共享**同一份内核映射 (而不是各自重建一份), 代价为 0 页; 内核高半区在
 * paging_init() 之后不再变化, 所以共享是安全的。
 * 调用前 dst 必须是一页 PMM 分配的、已清零的新 PML4。
 */
void paging_clone_kernel_half(uint64_t dst_pml4_phys, uint64_t src_pml4_phys);

/*
 * 在**指定**地址空间里建立一条 4 KiB 映射 / 解除映射 / 查询。
 * 返回 0 = 成功; 失败返回负错误码:
 *   -BANIX_EINVAL 参数非法 (va 未 4 KiB 对齐 / va 落在内核半区 / pa 为 0 或未对齐)
 *   -BANIX_ENOMEM 中间层页表页不足
 *   -BANIX_ENOENT 查询一个未映射的地址
 * 中间层页表页按需从 PMM 分配 (pmm 保证返回已清零的页)。
 * 查询得到的是**叶子的物理地址 + 完整 flags (含 PTE_USER / PTE_NX)**,
 * copy_from_user 正是靠它来确认"这一页确实属于用户且可读写"。
 */
int paging_map_page(uint64_t pml4_phys, uint64_t va, uint64_t pa, uint64_t flags);
int paging_unmap_page(uint64_t pml4_phys, uint64_t va);
int paging_query_page(uint64_t pml4_phys, uint64_t va,
                      uint64_t *pa_out, uint64_t *flags_out);

#endif /* BANIX_KERNEL_PAGING_H */
