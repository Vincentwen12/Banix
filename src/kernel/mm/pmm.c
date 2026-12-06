/*
 * Banix — 物理内存分配器 (bitmap, 1 位 = 1 页 = 4 KiB)。
 *
 * 设计要点 (与已批准计划一致, 验收按这些不变量判定):
 *
 *  1. 位图**不放 .bss**: pmm_init() 先算出**最高 USABLE 页尾**
 *     (highest_usable) 与所需字节数, 再从 Limine memmap 的 USABLE 区间里挑一段
 *     放得下、**尽量低位**的区域 (低位保证落在 HHDM 覆盖范围内), 清零后立即
 *     当作"永久保留"。挑不到就 panic 并打印所需字节数 —— 绝不静默降级。
 *
 *     位图规模只按 USABLE 区间算: 非 USABLE 的页永远不可分配, 不需要位图里的位。
 *     否则 QEMU 的 64 位 PCI aperture (巨大 RESERVED 空洞) 会把位图从 16 KiB
 *     撑到 32 MiB。地址空间最高页尾单独由 pmm_highest_phys() 暴露 (HHDM 用)。
 *  2. 初始化顺序: 全标"已用" -> 只清 LIMINE_MEMMAP_USABLE -> 再永久保留
 *     页 0 (空指针写入陷阱) / 整个内核镜像物理跨度 / 位图自身。
 *  3. 非 USABLE 类型 (RESERVED / BAD_MEMORY / ACPI_NVS / FRAMEBUFFER /
 *     RESERVED_MAPPED / BOOTLOADER_RECLAIMABLE / EXECUTABLE_AND_MODULES)
 *     永不可分配。阶段 2 刻意**不回收** BOOTLOADER_RECLAIMABLE: Limine 的
 *     response 与它给的栈还在那块内存里。
 *  4. 分配 first-fit 扫位图, 返回的页总是已清零 (经 g_bootinfo.hhdm_offset
 *     直接算虚拟地址, 刻意不依赖第二波的 paging 模块)。
 *  5. 结构性坏输入 (条目类型跳跃 / 相邻条目不合并 / base+length 溢出) 都不
 *     影响正确性: 条目按独立区间处理, 越界一律 clamp 到 total_pages。
 *     溢出条目绝不回绕: 地址空间最高页尾按 clamp 报告, 但"不可表示的区间"
 *     不参与位图定界 (否则坏数据会把位图撑到 2^49 字节), 并打印告警。
 */

#include <kernel/pmm.h>
#include <kernel/bootinfo.h>
#include <kernel/kprintf.h>
#include <kernel/kstring.h>
#include <kernel/panic.h>
#include <kernel/spinlock.h>

#include <limine.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PMM_PAGE_SIZE    4096ULL
#define PMM_PAGE_MASK    (PMM_PAGE_SIZE - 1ULL)
#define PMM_BITMAP_ALIGN 8ULL   /* 位图按 8 字节对齐, 允许整字读写 */

/* linker.ld 定义: 内核镜像的虚拟起止 (跨度含 .bss 里的 64 KiB 栈与 IPC 池)。 */
extern char __kernel_start[];
extern char __kernel_end[];

/* ------------------------------------------------------------------ */
/* 状态                                                                */
/* ------------------------------------------------------------------ */

static bool      g_initialized;
static uint64_t  g_highest_phys;        /* 所有条目 (含 MMIO 空洞) 的最高页尾 */
static uint64_t  g_highest_usable_phys; /* 仅 USABLE 条目的最高页尾: 位图覆盖范围 */
static uint64_t  g_total_pages;         /* = g_highest_usable_phys / 4096 */
static uint64_t *g_bitmap;            /* HHDM 虚拟指针 */
static uint64_t  g_bitmap_phys;
static uint64_t  g_bitmap_bytes;      /* ceil(total_pages / 8), 对外报告 */
static uint64_t  g_bitmap_span;       /* 实际占用的对齐后字节数 (>= bytes) */
static uint64_t  g_reserved_pages;    /* init 结束时的常量保留页数 */
static uint64_t  g_allocated_pages;   /* 当前在外的分配页数 */
static uint64_t  g_kernel_phys_start;
static uint64_t  g_kernel_phys_end;   /* exclusive */

/* ------------------------------------------------------------------ */
/* 互斥 (阶段 7)                                                       */
/* ------------------------------------------------------------------ */
/*
 * 为什么需要它: 阶段 7 起 pmm_alloc_page() **会被 #PF 调用**
 * (pf.c -> vspace_fault_in() -> pmm_alloc_page), 而 #PF 与时钟中断可以打断另一个
 * 正在分配的上下文。位图的"挑位 + 标记"是读改写, 一旦被打断:
 *
 *   A:   读到 g_bitmap[w], 挑中空闲位 p            (还没 mark)
 *        ---- 被 #PF/时钟打断 ----
 *   ISR: pmm_alloc_page() 读到同一个 w, 挑中同一个 p, mark + 清零 + 返回 p
 *   A:   bitmap_mark(p)  (**幂等**) -> 返回同一个 p
 *
 * 后果: 同一物理页 (可能是页表页) 交给两个拥有者, 而且**没有任何东西会发现** ——
 * bitmap_mark 幂等, 不报错; g_allocated_pages 还会少计。所以必须互斥。
 *
 * 为什么用 **irqsave** 而不是普通 spin_lock:
 *   调用者既有"IF=1 的进程上下文"(kheap / 用户态 #PF 之前的路径), 也有
 *   "IF=0 的 ISR 上下文"(#PF 处理里再缺页)。普通 spin_lock 在"持锁时被中断打断,
 *   中断处理里又去拿同一把锁"时会**自锁** —— 单核上就是死机。
 *   irqsave 先把 IF 关掉再拿锁, 于是这条路径根本不可能发生。
 *
 * 为什么**自己一把锁**而不复用别的模块的锁: 复用会让锁序依赖调用者 (pmm 可能被
 * 任何路径调用, 包括 kheap、loader、#PF), 一旦有别的锁在 pmm 之上, 就埋下 AB-BA。
 *
 * 【临界区该多大】位图的**挑选 + 标记 (以及 g_allocated_pages 的增减)** 必须在锁内 ——
 * 它们合起来才是一个原子的"认领"动作。而**清零新页可以在锁外**: 那个页一旦被标记,
 * 就已经归属本次调用, 别的上下文再也挑不到它 (标记在锁内完成 ⇒ 没有任何路径能拿到
 * 一个"未清零"的页); 清零本身不读也不改任何共享状态。把清零放进锁内只会让临界区
 * 长达 4096 字节的内存写, 徒增关中断时间。pmm_stats 另说: 它要读的正是同一批
 * 位图/计数, 必须在锁内取快照, 否则会读到"半个分配" (free_pages 出现不存在的跳变)。
 *
 * 【粒度: 为什么"每次分配各自加锁"就够】
 *   一次 vspace_fault_in 可能连着要 **1~4 个页** (数据页 + 新建的 PDPT/PD/PT), 也就是
 *   连着 4 个"挑位 + 标记"窗口。它们之间**不需要**保持任何不变量 (页表页与数据页彼此
 *   独立), 所以每次分配各自原子就足够 —— 没必要把整次 fault_in 塞进一个临界区。
 *   反过来说: 正因为有 4 个窗口, 漏掉锁的后果是"4 次机会里任何一次都可能双分配",
 *   这也是宿主机重入测试连续注入 4 个窗口的原因 (见 build/scratch-pmm)。
 */
static spinlock_t g_pmm_lock = SPINLOCK_INITIALIZER;

#ifdef PMM_MUT_NO_LOCK
/*
 * 变异构建 (仅宿主机测试): 故意去掉临界区, 用来证明重入断言真的会变红。
 * 用 sizeof 引用一下 g_pmm_lock, 免得变异构建里报"锁定义了却没用"的警告。
 */
#define PMM_LOCK_SAVE()      ((void)sizeof(g_pmm_lock), 0u)
#define PMM_LOCK_RESTORE(f)  ((void)(f))
#else
#define PMM_LOCK_SAVE()      spin_lock_irqsave(&g_pmm_lock)
#define PMM_LOCK_RESTORE(f)  spin_unlock_irqrestore(&g_pmm_lock, (f))
#endif

/*
 * 宿主机重入测试的注入点 (仅 -DPMM_TEST_HOOKS 时编进目标文件):
 * 在"挑中空闲位"之后、"标记"之前调用 —— 那正是被中断打断的窗口。
 * 生产构建里它是空语句, 不留任何开销与符号依赖。
 */
#ifdef PMM_TEST_HOOKS
extern void pmm_test_hook_after_pick(uint64_t page);
#define PMM_TEST_HOOK(page)  pmm_test_hook_after_pick(page)
#else
#define PMM_TEST_HOOK(page)  ((void)(page))
#endif

/* ------------------------------------------------------------------ */
/* 小工具                                                              */
/* ------------------------------------------------------------------ */

/* 调用方保证不溢出的小工具: 返回 start + length, 溢出时 clamp 到 UINT64_MAX。 */
static uint64_t clamp_end(uint64_t start, uint64_t length)
{
    if (start > UINT64_MAX - length)
        return UINT64_MAX;
    return start + length;
}

/* 把 [start, start+length) 向上取整到页边界 (clamp, 不溢出)。 */
static uint64_t page_align_up_end(uint64_t start, uint64_t length)
{
    uint64_t end = clamp_end(start, length);
    if (end > UINT64_MAX - PMM_PAGE_MASK)
        return UINT64_MAX & ~PMM_PAGE_MASK;
    return (end + PMM_PAGE_MASK) & ~PMM_PAGE_MASK;
}

static void *phys_to_virt(uint64_t phys)
{
    return (void *)(uintptr_t)(phys + g_bootinfo.hhdm_offset);
}

static void zero_phys_range(uint64_t phys, uint64_t bytes)
{
    if (bytes == 0)
        return;
    memset(phys_to_virt(phys), 0, (size_t)bytes);
}

/*
 * base+length 是否可表示。溢出返回 false —— 这种条目是坏数据, 绝不回绕。
 * 地址空间最高页尾仍按 clamp 到 UINT64_MAX 报告 (见 entry_end), 但**不**把它
 * 当成"可管理 RAM": 否则一个声称延伸到 2^64 的 USABLE 条目会让位图膨胀成
 * 2^49 字节。位图定界只认可表示的区间。
 */
static bool range_end(uint64_t base, uint64_t length, uint64_t *out)
{
    if (base > UINT64_MAX - length)
        return false;
    *out = base + length;
    return true;
}

static uint64_t entry_end(const struct limine_memmap_entry *e)
{
    uint64_t end;
    return range_end(e->base, e->length, &end) ? end : UINT64_MAX;
}

/* 统计 base+length 溢出的 USABLE 条目数 (用于告警, 不静默)。 */
static uint64_t count_usable_overflow_entries(void)
{
    uint64_t n = 0;
    for (uint64_t i = 0; i < g_bootinfo.memmap_entry_count; i++) {
        const struct limine_memmap_entry *e = g_bootinfo.memmap_entries[i];
        if (e == NULL || e->type != LIMINE_MEMMAP_USABLE)
            continue;
        uint64_t end;
        if (!range_end(e->base, e->length, &end))
            n++;
    }
    return n;
}

/* ------------------------------------------------------------------ */
/* 位图位操作                                                          */
/* ------------------------------------------------------------------ */

static bool bitmap_test(uint64_t page)
{
    return ((g_bitmap[page >> 6] >> (page & 63)) & 1ULL) != 0;
}

static void bitmap_mark(uint64_t page)
{
    g_bitmap[page >> 6] |= (1ULL << (page & 63));
}

static void bitmap_unmark(uint64_t page)
{
    g_bitmap[page >> 6] &= ~(1ULL << (page & 63));
}

/* 把 [phys_start, phys_start+length) 覆盖的整页标为"已用" (越界 clamp)。 */
static void bitmap_mark_range(uint64_t phys_start, uint64_t length)
{
    if (length == 0)
        return;

    uint64_t first = (phys_start & ~PMM_PAGE_MASK) / PMM_PAGE_SIZE;
    uint64_t last = page_align_up_end(phys_start, length) / PMM_PAGE_SIZE;
    if (last > g_total_pages)
        last = g_total_pages;

    for (uint64_t page = first; page < last; page++)
        bitmap_mark(page);
}

/* 把 [phys_start, phys_start+length) 覆盖的整页标为"可分配" (越界 clamp)。 */
static void bitmap_unmark_range(uint64_t phys_start, uint64_t length)
{
    if (length == 0)
        return;

    uint64_t first = (phys_start & ~PMM_PAGE_MASK) / PMM_PAGE_SIZE;
    uint64_t last = page_align_up_end(phys_start, length) / PMM_PAGE_SIZE;
    if (last > g_total_pages)
        last = g_total_pages;

    for (uint64_t page = first; page < last; page++)
        bitmap_unmark(page);
}

/*
 * 位计数。刻意不用 __builtin_popcountll: -march=x86-64 下 GCC 会把它展开成
 * libgcc 的 __popcountdi2 调用, 而内核是 -nostdlib 链接的, 会直接漏符号。
 * SWAR (分治加法) 版本无任何外部依赖。
 */
static uint64_t popcount64(uint64_t v)
{
    v -= (v >> 1) & 0x5555555555555555ULL;
    v = (v & 0x3333333333333333ULL) + ((v >> 2) & 0x3333333333333333ULL);
    v = (v + (v >> 4)) & 0x0F0F0F0F0F0F0F0FULL;
    return (v * 0x0101010101010101ULL) >> 56;
}

/* 统计 [0, total_pages) 内已用位数 (忽略最后一字里超出 total_pages 的填充位)。 */
static uint64_t count_used_pages(void)
{
    uint64_t words = (g_total_pages + 63) / 64;
    uint64_t used = 0;

    for (uint64_t w = 0; w < words; w++) {
        uint64_t v = g_bitmap[w];
        if (w == words - 1) {
            uint64_t bits = g_total_pages - w * 64;
            if (bits < 64)
                v &= (1ULL << bits) - 1;
        }
        used += popcount64(v);
    }
    return used;
}

/* ------------------------------------------------------------------ */
/* memmap 分析                                                         */
/* ------------------------------------------------------------------ */

/*
 * 最高页尾。usable_only = false 时取**所有**条目 (含 MMIO 空洞) 的
 * base+length 最大值 (溢出 clamp 到 UINT64_MAX, 绝不回绕成小值);
 * usable_only = true 时只看 LIMINE_MEMMAP_USABLE, 且**跳过 base+length 溢出的
 * 坏条目** (不可表示的区间不能当作可管理 RAM, 否则位图会膨胀到 2^49 字节)。
 * 结果向上取整到页边界。不硬编码任何容量假设。
 */
static uint64_t highest_end_for(bool usable_only)
{
    uint64_t max_end = 0;

    for (uint64_t i = 0; i < g_bootinfo.memmap_entry_count; i++) {
        const struct limine_memmap_entry *e = g_bootinfo.memmap_entries[i];
        if (e == NULL)
            continue;

        uint64_t end;
        if (usable_only) {
            if (e->type != LIMINE_MEMMAP_USABLE)
                continue;
            if (!range_end(e->base, e->length, &end))
                continue;              /* 坏条目: 不参与位图定界 */
        } else {
            end = entry_end(e);        /* 地址空间: 溢出 clamp 到 UINT64_MAX */
        }

        if (end > max_end)
            max_end = end;
    }

    uint64_t pages = max_end / PMM_PAGE_SIZE;
    if ((max_end & PMM_PAGE_MASK) != 0)
        pages++;

    /* clamp: 保证 pages * PAGE_SIZE 不溢出 */
    const uint64_t max_pages = UINT64_MAX / PMM_PAGE_SIZE;
    if (pages > max_pages)
        pages = max_pages;

    return pages * PMM_PAGE_SIZE;
}

/* 地址空间最高页尾 (含 MMIO 空洞) —— 供 HHDM 定界, 不决定位图大小。 */
static uint64_t compute_highest_phys(void)
{
    return highest_end_for(false);
}

/* 最高可用 RAM 尾 —— 位图规模与 total_pages 以此为界。 */
static uint64_t compute_highest_usable_phys(void)
{
    return highest_end_for(true);
}

/*
 * 在 USABLE 条目里找一段 >= need 的区域放位图, 取**最低**的那个基址
 * (低位 = 一定落在 HHDM 覆盖范围内, 且不浪费高地址)。找不到直接 panic。
 *
 * 两个安全性约束:
 *   - 页 0 永远不作为候选 (位图按 8 字节对齐, 候选最低从 0x1000 起);
 *   - 候选区间**不得与内核镜像物理跨度重叠**。正常情况下 Limine 会把内核
 *     标成 EXECUTABLE_AND_MODULES (非 USABLE), 这条约束不会触发; 但万一
 *     memmap 把内核所在区间报成 USABLE, 不排除就会在初始化时把内核镜像
 *     当成位图 memset 掉。重叠时把候选推到内核跨度之后。
 */
static uint64_t find_bitmap_phys(uint64_t need)
{
    uint64_t best = 0;
    bool found = false;

    for (uint64_t i = 0; i < g_bootinfo.memmap_entry_count; i++) {
        const struct limine_memmap_entry *e = g_bootinfo.memmap_entries[i];
        if (e == NULL || e->type != LIMINE_MEMMAP_USABLE || e->length == 0)
            continue;

        /* 对齐到 8 字节 (溢出无意义, 直接跳过该条目) */
        if (e->base > UINT64_MAX - (PMM_BITMAP_ALIGN - 1))
            continue;
        uint64_t cand = (e->base + (PMM_BITMAP_ALIGN - 1)) & ~(PMM_BITMAP_ALIGN - 1);
        if (cand < PMM_PAGE_SIZE)
            cand = PMM_PAGE_SIZE;      /* 页 0 不做位图 */

        uint64_t end;
        if (!range_end(e->base, e->length, &end))
            continue;                  /* 溢出条目: 区间不可表示, 不做位图候选 */

        /* 与内核镜像物理跨度重叠 -> 移到内核跨度之后 */
        if (g_kernel_phys_end > g_kernel_phys_start &&
            cand < g_kernel_phys_end && end > g_kernel_phys_start) {
            if (g_kernel_phys_end > UINT64_MAX - (PMM_BITMAP_ALIGN - 1))
                continue;
            cand = (g_kernel_phys_end + (PMM_BITMAP_ALIGN - 1)) & ~(PMM_BITMAP_ALIGN - 1);
        }

        if (cand > end || end - cand < need)
            continue;

        if (!found || cand < best) {
            best = cand;
            found = true;
        }
    }

    if (!found)
        panic("pmm: no USABLE memmap region >= %llu bytes for the page bitmap "
              "(entries=%llu)",
              (unsigned long long)need,
              (unsigned long long)g_bootinfo.memmap_entry_count);

    return best;
}

static bool is_usable_phys(uint64_t phys)
{
    for (uint64_t i = 0; i < g_bootinfo.memmap_entry_count; i++) {
        const struct limine_memmap_entry *e = g_bootinfo.memmap_entries[i];
        if (e == NULL || e->type != LIMINE_MEMMAP_USABLE || e->length == 0)
            continue;
        if (phys >= e->base && phys - e->base < e->length)
            return true;
    }
    return false;
}

/*
 * 内核镜像的物理跨度: 长度取 linker 符号 __kernel_end - __kernel_start
 * (含 .bss 里的 64 KiB 栈与 IPC 静态池); 物理基址靠 Limine 的重定位信息换算。
 *
 * 兜底说明: 若 Limine 没给 exec address response, 显式打印警告并跳过这次
 * 额外保留 —— 内核镜像所在区间在 memmap 里本来就是 EXECUTABLE_AND_MODULES,
 * 按第 3 条永不可分配, 所以并不存在被分配出去的风险。
 */
static void compute_kernel_phys_span(void)
{
    uint64_t kstart = (uint64_t)(uintptr_t)__kernel_start;
    uint64_t kend = (uint64_t)(uintptr_t)__kernel_end;

    g_kernel_phys_start = 0;
    g_kernel_phys_end = 0;

    if (kend <= kstart)
        return;                    /* 链接脚本保证不会发生 */

    if (g_bootinfo.exec_addr_available && g_bootinfo.exec_virtual_base != 0 &&
        kstart >= g_bootinfo.exec_virtual_base) {
        uint64_t base = g_bootinfo.exec_physical_base +
                        (kstart - g_bootinfo.exec_virtual_base);
        g_kernel_phys_start = base & ~PMM_PAGE_MASK;
        g_kernel_phys_end = page_align_up_end(base, kend - kstart);
    } else {
        kprintf("[pmm] warning: Limine exec address unavailable; "
                "kernel span reservation skipped "
                "(EXECUTABLE_AND_MODULES is never allocatable)\n");
    }
}

/* ------------------------------------------------------------------ */
/* 初始化                                                              */
/* ------------------------------------------------------------------ */

void pmm_init(void)
{
    if (g_initialized) {
        kprintf("[pmm] warning: pmm_init called twice, ignored\n");
        return;
    }

    if (!g_bootinfo.memmap_available || g_bootinfo.memmap_entries == NULL ||
        g_bootinfo.memmap_entry_count == 0)
        panic("pmm: memmap unavailable (available=%d entries=%p count=%llu)",
              (int)g_bootinfo.memmap_available,
              (const void *)g_bootinfo.memmap_entries,
              (unsigned long long)g_bootinfo.memmap_entry_count);

    g_highest_phys = compute_highest_phys();
    g_highest_usable_phys = compute_highest_usable_phys();

    uint64_t bad_entries = count_usable_overflow_entries();
    if (bad_entries != 0)
        kprintf("[pmm] warning: %llu USABLE memmap entry(ies) have overflowing "
                "base+length; excluded from bitmap sizing "
                "(pmm_highest_phys still clamps, never wraps)\n",
                (unsigned long long)bad_entries);

    /*
     * 位图只需覆盖"可能被分配的页" = USABLE 区间, 所以规模按最高 USABLE 页尾
     * 计算, 而不是按地址空间最高页尾 (后者会被 QEMU 的 64 位 PCI aperture 撑爆)。
     * 非 USABLE 的页没有位图位, 也永远不可能被分配。
     */
    if (g_highest_usable_phys < PMM_PAGE_SIZE)
        panic("pmm: memmap has no USABLE page "
              "(highest_usable=0x%llx highest=0x%llx)",
              (unsigned long long)g_highest_usable_phys,
              (unsigned long long)g_highest_phys);

    g_total_pages = g_highest_usable_phys / PMM_PAGE_SIZE;
    g_bitmap_bytes = (g_total_pages + 7) / 8;
    g_bitmap_span = (g_bitmap_bytes + (PMM_BITMAP_ALIGN - 1)) & ~(PMM_BITMAP_ALIGN - 1);
    if (g_bitmap_span == 0)
        g_bitmap_span = PMM_BITMAP_ALIGN;

    if (!g_bootinfo.hhdm_available)
        kprintf("[pmm] warning: HHDM offset unavailable; assuming 0 for bitmap access\n");

    /*
     * 先算出内核镜像的物理跨度: 位图放置必须避开它 (见 find_bitmap_phys),
     * 之后再把它整段永久保留。计算只用 linker 符号 + Limine 重定位信息,
     * 不依赖位图, 所以可以提前。
     */
    compute_kernel_phys_span();

    g_bitmap_phys = find_bitmap_phys(g_bitmap_span);
    g_bitmap = (uint64_t *)(uintptr_t)(g_bitmap_phys + g_bootinfo.hhdm_offset);

    /* (1) 先清零 (证明这段 USABLE 内存确实可写), 再全部标"已用"。 */
    memset(g_bitmap, 0x00, (size_t)g_bitmap_span);
    memset(g_bitmap, 0xFF, (size_t)g_bitmap_span);

    /* (2) 只有 USABLE 的页变成可分配。 */
    for (uint64_t i = 0; i < g_bootinfo.memmap_entry_count; i++) {
        const struct limine_memmap_entry *e = g_bootinfo.memmap_entries[i];
        if (e == NULL || e->type != LIMINE_MEMMAP_USABLE || e->length == 0)
            continue;
        bitmap_unmark_range(e->base, e->length);
    }

    /* (3) 永久保留: 页 0 (base revision 3+ 起 0..0x1000 可能被标 usable)。 */
    bitmap_mark_range(0, PMM_PAGE_SIZE);

    /* (3) 永久保留: 整个内核镜像跨度, 不只是首页 (跨度已在放置位图前算好)。 */
    if (g_kernel_phys_end > g_kernel_phys_start)
        bitmap_mark_range(g_kernel_phys_start, g_kernel_phys_end - g_kernel_phys_start);

    /* (3) 永久保留: 位图自身。 */
    bitmap_mark_range(g_bitmap_phys, g_bitmap_span);

    g_reserved_pages = count_used_pages();
    g_allocated_pages = 0;
    g_initialized = true;

    struct pmm_stats st;
    pmm_stats(&st);
    kprintf("[pmm] bitmap phys=0x%016llx bytes=%llu reserved=%llu | "
            "highest=0x%016llx highest_usable=0x%016llx "
            "total=%llu used=%llu free=%llu\n",
            (unsigned long long)g_bitmap_phys,
            (unsigned long long)g_bitmap_bytes,
            (unsigned long long)g_reserved_pages,
            (unsigned long long)g_highest_phys,
            (unsigned long long)g_highest_usable_phys,
            (unsigned long long)st.total_pages,
            (unsigned long long)st.used_pages,
            (unsigned long long)st.free_pages);
}

/* ------------------------------------------------------------------ */
/* 分配 / 释放                                                         */
/* ------------------------------------------------------------------ */

uint64_t pmm_alloc_page(void)
{
    uint64_t page = 0;
    int      found = 0;
    uint64_t flags;

    if (!g_initialized || g_total_pages == 0)
        return 0;

    flags = PMM_LOCK_SAVE();

    {
        const uint64_t words = (g_total_pages + 63) / 64;

        for (uint64_t w = 0; w < words; w++) {
            uint64_t used = g_bitmap[w];
            if (used == UINT64_MAX)
                continue;

            uint64_t free_bits = ~used;
            /* 最后一字里超出 total_pages 的位在建位图时已置 1, 这里再保险一次 */
            if (w == words - 1) {
                uint64_t bits = g_total_pages - w * 64;
                if (bits < 64)
                    free_bits &= (1ULL << bits) - 1;
            }
            if (free_bits == 0)
                continue;

            page = w * 64 + (uint64_t)__builtin_ctzll(free_bits);
            if (page >= g_total_pages)
                continue;

            /* 就在这里被 #PF/时钟打断 —— 锁保证 ISR 进不来 (见文件头互斥说明) */
            PMM_TEST_HOOK(page);

            bitmap_mark(page);
            g_allocated_pages++;
            found = 1;
            break;
        }
    }

    PMM_LOCK_RESTORE(flags);

    if (!found)
        return 0;

    /* 锁外清零: 该页已归属本次调用, 不读也不改共享状态 (理由见文件头) */
    zero_phys_range(page * PMM_PAGE_SIZE, PMM_PAGE_SIZE);
    return page * PMM_PAGE_SIZE;
}

uint64_t pmm_alloc_pages(uint64_t n)
{
    uint64_t start = 0;
    int      found = 0;
    uint64_t flags;

    if (!g_initialized || n == 0 || n > g_total_pages)
        return 0;
    if (n == 1)
        return pmm_alloc_page();

    flags = PMM_LOCK_SAVE();

    {
        uint64_t run = 0;

        for (uint64_t page = 0; page < g_total_pages; page++) {
            if (bitmap_test(page)) {
                run = 0;
                continue;
            }
            if (run == 0)
                start = page;
            run++;
            if (run == n) {
                /* 整段一次认领: 挑 + 标记必须在同一个临界区里, 否则会被插队 */
                for (uint64_t p = start; p < start + n; p++)
                    bitmap_mark(p);
                g_allocated_pages += n;
                found = 1;
                break;
            }
        }
    }

    PMM_LOCK_RESTORE(flags);

    if (!found)
        return 0;

    zero_phys_range(start * PMM_PAGE_SIZE, n * PMM_PAGE_SIZE);
    return start * PMM_PAGE_SIZE;
}

void pmm_free_page(uint64_t phys)
{
    if (!g_initialized)
        return;

    /* 非法地址 / 越界 / 非 USABLE / 永久保留页 / 重复释放: 全部安全忽略。 */
    if ((phys & PMM_PAGE_MASK) != 0 || phys == 0 || phys >= g_highest_usable_phys)
        return;
    if (!is_usable_phys(phys))
        return;

    uint64_t page = phys / PMM_PAGE_SIZE;

    if (page == 0)
        return;
    if (phys >= g_bitmap_phys && phys - g_bitmap_phys < g_bitmap_span)
        return;
    if (g_kernel_phys_end > g_kernel_phys_start &&
        phys >= g_kernel_phys_start &&
        phys - g_kernel_phys_start < (g_kernel_phys_end - g_kernel_phys_start))
        return;

    /*
     * 位图的"测 + 清"与计数必须原子: 中断里若正在分配同一个字, 少一次锁就会
     * 出现"清掉别人刚标记的位" (把已分配的页当成空闲) —— 比双分配更难查。
     */
    {
        const uint64_t flags = PMM_LOCK_SAVE();

        if (!bitmap_test(page)) {
            PMM_LOCK_RESTORE(flags);
            return;                /* 本来就空闲: 双重释放, 忽略 */
        }

        bitmap_unmark(page);
        if (g_allocated_pages > 0)
            g_allocated_pages--;

        PMM_LOCK_RESTORE(flags);
    }
}

void pmm_free_pages(uint64_t phys, uint64_t n)
{
    /*
     * 逐页走 pmm_free_page: 每一页的"测 + 清"各自是一个原子动作, 而页与页之间没有
     * 需要保持的跨页不变量 (位图里位是独立的)。所以这里不需要一个大临界区 ——
     * 那样只会把关中断的时间拉长到 n 倍, 不换来任何额外的正确性。
     */
    for (uint64_t i = 0; i < n; i++) {
        if (i > (UINT64_MAX - phys) / PMM_PAGE_SIZE)
            break;
        pmm_free_page(phys + i * PMM_PAGE_SIZE);
    }
}

void pmm_stats(struct pmm_stats *out)
{
    uint64_t total, used, reserved;

    if (out == NULL)
        return;

    if (!g_initialized || g_total_pages == 0) {
        out->total_pages = 0;
        out->used_pages = 0;
        out->free_pages = 0;
        out->reserved_pages = 0;
        return;
    }

    /*
     * 在锁内取快照: count_used_pages 逐字扫位图, 若与并发的分配/释放交错, 会读到
     * "半个分配" (旧字与新的 g_allocated_pages 混在一起), 于是 free_pages 出现
     * 一次不存在的跳变 —— 泄漏判定会被这种假象误导。
     */
    {
        const uint64_t flags = PMM_LOCK_SAVE();

        total = g_total_pages;
        used = count_used_pages();
        reserved = g_reserved_pages;

        PMM_LOCK_RESTORE(flags);
    }

    out->total_pages = total;
    out->used_pages = used;
    out->free_pages = total - used;
    out->reserved_pages = reserved;
}

uint64_t pmm_highest_phys(void)
{
    /*
     * pmm_init 之前返回 0 —— kheap.c / paging.c 都用 `pmm_highest_phys() == 0`
     * 当作"PMM 是否已初始化"的探针, 所以这里**不能**惰性计算 memmap。
     */
    return g_highest_phys;
}

uint64_t pmm_highest_usable_phys(void)
{
    /* 同上: 未初始化时返回 0。 */
    return g_highest_usable_phys;
}

uint64_t pmm_bitmap_phys(void)
{
    return g_bitmap_phys;
}

size_t pmm_bitmap_bytes(void)
{
    return (size_t)g_bitmap_bytes;
}
