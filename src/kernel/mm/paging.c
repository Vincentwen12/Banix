/*
 * Banix — 页表重建 (4 级分页) 与 HHDM (阶段 2)
 *
 * ============================================================================
 * 本文件唯一的目的: 在**不丢现场**的前提下, 把 CR3 换成我们自己建的新页表。
 * 切错一次 = 三重故障 = 屏幕/串口什么都没有, 所以所有防线都必须放在切 CR3 之前。
 * ============================================================================
 *
 * 关键事实 (阶段 1/2 实测, 也是本任务最容易出错的地方):
 *
 *     exec_physical_base = 0x1de29000..0x1de39000 (具体值每次构建都变)
 *                          4 KiB 对齐, **不是 2 MiB 对齐** (余 0x29000/0x39000)
 *     exec_virtual_base  = 0xffffffff80000000   (2 MiB 对齐)
 *     映射关系恒为: PA = VA - exec_virtual_base + exec_physical_base
 *
 * 2 MiB 大页要求 PD 项的虚拟基址与物理基址**同时** 2 MiB 对齐。这里虚拟侧对齐
 * 而物理侧不是, 所以这个映射**根本无法用 2 MiB 大页表达**: 硬用会让
 * VA 0xffffffff80000000 映到 align2M(exec_physical_base), 偏差正好是那个余数
 * (228 KiB 量级) —— 切完 CR3 取第一条指令就读到错误物理地址, 立刻三重故障。
 * 因此内核镜像必须逐 4 KiB 精确映射 (build_kernel_map), 且切 CR3 前的第 1 条
 * 走表自检就是 "translate(exec_virtual_base) == exec_physical_base 精确相等"。
 *
 * HHDM 侧相反: PA = VA - hhdm_offset, 只要 hhdm_offset 自己 2 MiB 对齐, 2 MiB
 * 大页就自洽。但这个前提必须**显式校验** (hhdm_offset % 2 MiB == 0), 不满足就
 * 退回 4 KiB 页并打印警告 (build_hhdm_map), 绝不硬用。
 *
 * 另外两条容易踩的坑:
 *   - PML4 索引一律由 hhdm_offset 实算 ((hhdm_offset >> 39) & 0x1FF), 绝不写死
 *     256 —— 实测 QEMU 下确实是 256, 但这是 bootloader 的自由, 不是我们的假设。
 *   - HHDM 的缓存属性按 memmap 决定: 只有**被单个 WB 类型条目完整覆盖**的 2 MiB
 *     页才用 WB, 其余一律 UC (PCD|PWT)。这样 LAPIC/IOAPIC (0xFEE00000/0xFEC00000)
 *     /framebuffer/空洞永远不会带着 WB 属性 —— 用 WB 访问 LAPIC 不生效是经典错误。
 *     宁可慢: 部分覆盖的页一律 UC, 换来"设备寄存器绝不进 WB"的硬保证。
 */

#include <kernel/paging.h>

#include <banix/error.h>        /* BANIX_OK / BANIX_EINVAL / ... (阶段 4 追加的映射原语用) */
#include <kernel/bootinfo.h>
#include <kernel/io.h>
#include <kernel/kprintf.h>
#include <kernel/panic.h>
#include <kernel/pmm.h>
#include <kernel/vspace.h>      /* VSPACE_MIN_ADDR / VSPACE_USER_TOP (用户半区边界) */

#include <limine.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* linker.ld 定义: 内核镜像的虚拟起止 (跨度含 .bss 里的 64 KiB BSP 栈与 IPC 池)。 */
extern char __kernel_start[];
extern char __kernel_end[];

/* ------------------------------------------------------------------ 常量 */

#define SIZE_4K   0x1000ULL
#define MASK_4K   0x0FFFULL
#define SIZE_2M   0x200000ULL
#define MASK_2M   0x1FFFFFULL
#define SIZE_1G   0x40000000ULL
#define MASK_1G   0x3FFFFFFFULL

/*
 * PTE_PRESENT / PTE_WRITE / PTE_PWT / PTE_PCD 自阶段 4 起由 paging.h 对外提供
 * (值完全相同: 1 / 2 / 8 / 0x10), 这里不再重复定义, 只留对外头没有的两个。
 * 阶段 2 的行为因此一字不变。
 */
#define PTE_HUGE    0x080ULL   /* PDPTE: 1 GiB 页; PDE: 2 MiB 页 */
#define PTE_ADDR    0x000FFFFFFFFFF000ULL

/*
 * 阶段 2 刻意不给内核映射置 NX (那时 EFER.NXE 未必打开, 置位会变成保留位故障)。
 * 阶段 4 的 elf.c 会给**用户**非可执行段置 NX —— 那是冻结头的明确要求, 只影响
 * 用户映射; 本文件的既有内核/HHDM 映射仍然不置 NX。
 */

#define IDX_MASK 0x1FFULL

/* ------------------------------------------------------------------ 状态 */

static bool     g_initialized;
static uint64_t g_pml4_phys;        /* 新页表根 */
static uint64_t g_hhdm_limit;       /* HHDM 覆盖字节数 */
static uint64_t g_kernel_phys;      /* == exec_physical_base */
static uint64_t g_kernel_span;      /* __kernel_end - __kernel_start */
static uint64_t g_kernel_map_bytes; /* 对齐到 4 KiB 的映射长度 */
static bool     g_hhdm_use_2mib;    /* hhdm_offset 2 MiB 对齐时为 true */

/* 页表页统计 (只用于诊断与向 Lead 报告, 不影响正确性) */
static uint64_t g_pml4_pages;
static uint64_t g_kernel_pdpt_pages, g_kernel_pd_pages, g_kernel_pt_pages;
static uint64_t g_hhdm_pdpt_pages, g_hhdm_pd_pages, g_hhdm_pt_pages;

/* ------------------------------------------------------------------ 小工具 */

static uint64_t align_up(uint64_t v, uint64_t a)
{
    return (v + (a - 1)) & ~(a - 1);
}

/* 页表页的访问一律经 HHDM 换算成虚拟地址; 只有 4 KiB 对齐的**物理**值进 CR3。 */
static uint64_t *phys_to_ptr(uint64_t phys)
{
    return (uint64_t *)(uintptr_t)(phys + g_bootinfo.hhdm_offset);
}

/* 规范地址检查: bit47 为 0 时高 17 位必须全 0, 为 1 时必须全 1。 */
static bool is_canonical(uint64_t va)
{
    uint64_t top = va >> 47;
    return top == 0 || top == 0x1FFFFULL;
}

static void pml4_indices(uint64_t va, uint64_t *i4, uint64_t *i3, uint64_t *i2, uint64_t *i1)
{
    *i4 = (va >> 39) & IDX_MASK;
    *i3 = (va >> 30) & IDX_MASK;
    *i2 = (va >> 21) & IDX_MASK;
    *i1 = (va >> 12) & IDX_MASK;
}

/* 取一张已清零的页表页 (pmm 保证返回内容为 0)。拿不到就直接 panic: 此时
   新表不完整, 绝不能继续走到切 CR3。 */
static uint64_t alloc_table_page(const char *what)
{
    uint64_t phys = pmm_alloc_page();
    if (phys == 0)
        panic("paging: out of physical pages while allocating %s table "
              "(CR3 NOT loaded)", what);
    return phys;
}

/*
 * 取 table[index] 指向的子表, 不存在就地分配一张。返回子表虚拟指针。
 * counter 统计分配次数 (诊断用)。
 */
static uint64_t *ensure_child(uint64_t *table, uint64_t index, uint64_t *counter, const char *what)
{
    uint64_t e = table[index];

    if (e & PTE_PRESENT) {
        if (e & PTE_HUGE)
            panic("paging: %s: entry %llu is already a huge page, cannot descend",
                  what, (unsigned long long)index);
        return phys_to_ptr(e & PTE_ADDR);
    }

    uint64_t phys = alloc_table_page(what);
    table[index] = phys | PTE_PRESENT | PTE_WRITE;
    (*counter)++;
    return phys_to_ptr(phys);
}

/* ------------------------------------------------------------------ 走表 */

/*
 * 在**指定的** PML4 上手工走四级页表。返回物理地址, 未映射返回 0。
 * 支持 PDPTE 的 1 GiB 页与 PDE 的 2 MiB 页 (HHDM 用的就是 2 MiB 页)。
 */
static uint64_t walk_table(uint64_t pml4_phys, uint64_t va)
{
    if (pml4_phys == 0 || !is_canonical(va))
        return 0;

    uint64_t i4, i3, i2, i1;
    pml4_indices(va, &i4, &i3, &i2, &i1);

    uint64_t e = phys_to_ptr(pml4_phys)[i4];
    if (!(e & PTE_PRESENT))
        return 0;

    e = phys_to_ptr(e & PTE_ADDR)[i3];
    if (!(e & PTE_PRESENT))
        return 0;
    if (e & PTE_HUGE)
        return (e & PTE_ADDR & ~MASK_1G) | (va & MASK_1G);

    e = phys_to_ptr(e & PTE_ADDR)[i2];
    if (!(e & PTE_PRESENT))
        return 0;
    if (e & PTE_HUGE)
        return (e & PTE_ADDR & ~MASK_2M) | (va & MASK_2M);

    e = phys_to_ptr(e & PTE_ADDR)[i1];
    if (!(e & PTE_PRESENT))
        return 0;

    return (e & PTE_ADDR) | (va & MASK_4K);
}

uint64_t paging_translate(uint64_t virt)
{
    /* 尚未初始化时也允许查询: 用当前 CR3 (诊断/崩溃路径友好)。 */
    uint64_t root = g_pml4_phys ? g_pml4_phys : (read_cr3() & PTE_ADDR);
    return walk_table(root, virt);
}

/* ------------------------------------------------------------------ memmap 缓存属性 */

static bool is_wb_type(uint64_t type)
{
    switch (type) {
    case LIMINE_MEMMAP_USABLE:
    case LIMINE_MEMMAP_BOOTLOADER_RECLAIMABLE:
    case LIMINE_MEMMAP_EXECUTABLE_AND_MODULES:
    case LIMINE_MEMMAP_ACPI_RECLAIMABLE:
        return true;                     /* 这些是 RAM, WB */
    default:
        return false;                    /* MMIO / framebuffer / ACPI_NVS / BAD / 空洞: UC */
    }
}

/* base + length, 溢出时 clamp (与 pmm.c 的 clamp_end 同语义)。 */
static uint64_t entry_end(const struct limine_memmap_entry *e)
{
    if (e->base > UINT64_MAX - e->length)
        return UINT64_MAX;
    return e->base + e->length;
}

/*
 * [start, start+len) 是否由**单个** WB 类型 memmap 条目完整覆盖。
 *
 * 刻意要求"完整覆盖": 部分覆盖时另一部分是模块/设备/空洞, 给它 WB 就可能把
 * 设备寄存器拉进缓存 (LAPIC 经典错误)。部分覆盖一律 UC, 只损失一点性能。
 */
static bool phys_range_is_wb(uint64_t start, uint64_t len)
{
    if (!g_bootinfo.memmap_available || g_bootinfo.memmap_entries == NULL)
        return false;

    uint64_t end = start + len;          /* len <= 2 MiB, start < 2^47, 不会溢出 */

    for (uint64_t i = 0; i < g_bootinfo.memmap_entry_count; i++) {
        const struct limine_memmap_entry *e = g_bootinfo.memmap_entries[i];
        if (e == NULL || e->length == 0 || !is_wb_type(e->type))
            continue;
        if (e->base <= start && entry_end(e) >= end)
            return true;
    }
    return false;
}

/*
 * [start, start+len) 是否与任何 WB (RAM) 类型条目**有交集**。
 * 用于把 UC 块分成两类: "部分覆盖 RAM 的交界块" 与 "纯 MMIO/空洞" —— 前者是
 * 判据保守所致 (可解释), 后者是设备/空洞, 必须 UC。
 */
static bool phys_range_touches_wb(uint64_t start, uint64_t len)
{
    if (!g_bootinfo.memmap_available || g_bootinfo.memmap_entries == NULL)
        return false;

    uint64_t end = start + len;

    for (uint64_t i = 0; i < g_bootinfo.memmap_entry_count; i++) {
        const struct limine_memmap_entry *e = g_bootinfo.memmap_entries[i];
        if (e == NULL || e->length == 0 || !is_wb_type(e->type))
            continue;
        if (e->base < end && start < entry_end(e))
            return true;
    }
    return false;
}

/*
 * 真实 RAM 的最高页尾 (只看 RAM 类型条目: USABLE / BOOTLOADER_RECLAIMABLE /
 * EXECUTABLE_AND_MODULES / ACPI_RECLAIMABLE)。
 *
 * 刻意**不用** pmm_highest_phys(): 后者取的是所有 memmap 条目 max(base+length),
 * QEMU 的 64 位 PCI aperture (保留/空洞, 实测顶到 1 TiB) 会把它算进去, 用来定
 * HHDM 覆盖范围会白白映射上 TiB 的空洞 (1024 个 PD 页 + 524042 个 UC 条目)。
 * HHDM 只需要覆盖「真实 RAM + 4 GiB 以内的低端 MMIO」。
 */
static uint64_t memmap_ram_end(void)
{
    if (!g_bootinfo.memmap_available || g_bootinfo.memmap_entries == NULL)
        return 0;

    uint64_t best = 0;

    for (uint64_t i = 0; i < g_bootinfo.memmap_entry_count; i++) {
        const struct limine_memmap_entry *e = g_bootinfo.memmap_entries[i];
        if (e == NULL || e->length == 0 || !is_wb_type(e->type))
            continue;
        uint64_t end = entry_end(e);
        if (end > best)
            best = end;
    }
    return best;
}

/* ------------------------------------------------------------------ 内核 4 KiB 精确映射 */

/*
 * 内核镜像必须逐 4 KiB 映射, 理由见文件头 (物理基址不是 2 MiB 对齐, 大页表达不了)。
 * 对 [exec_virtual_base, +map_bytes) 内每个 2 MiB 虚拟块分配一张 PT, 填 512 个
 * 4 KiB 项: PA = exec_physical_base + (VA - exec_virtual_base)。
 * 超出 map_bytes 的项保持 not-present。
 */
static void build_kernel_map(void)
{
    uint64_t ecb = g_bootinfo.exec_physical_base;
    uint64_t ecv = g_bootinfo.exec_virtual_base;
    uint64_t kstart = (uint64_t)(uintptr_t)__kernel_start;
    uint64_t kend = (uint64_t)(uintptr_t)__kernel_end;

    if (!g_bootinfo.exec_addr_available || ecb == 0 || ecv == 0)
        panic("paging: Limine exec address unavailable (phys=0x%llx virt=0x%llx); "
              "cannot rebuild the kernel mapping (CR3 NOT loaded)",
              (unsigned long long)ecb, (unsigned long long)ecv);
    if ((ecb & MASK_4K) != 0 || (ecv & MASK_4K) != 0)
        panic("paging: exec base is not 4 KiB aligned (phys=0x%llx virt=0x%llx)",
              (unsigned long long)ecb, (unsigned long long)ecv);
    if (kend <= kstart)
        panic("paging: bogus kernel span (__kernel_start=0x%llx __kernel_end=0x%llx)",
              (unsigned long long)kstart, (unsigned long long)kend);
    if (kstart < ecv || kstart - ecv > UINT64_MAX - (kend - kstart))
        panic("paging: kernel symbols outside [exec_virtual_base, ...) "
              "(start=0x%llx exec_virt=0x%llx)",
              (unsigned long long)kstart, (unsigned long long)ecv);

    g_kernel_phys = ecb;
    g_kernel_span = kend - kstart;
    /* 一般情况下 kstart == ecv, front 为 0。 */
    uint64_t front = kstart - ecv;
    g_kernel_map_bytes = align_up(front + g_kernel_span, SIZE_4K);

    uint64_t *pml4 = phys_to_ptr(g_pml4_phys);
    uint64_t chunks = (g_kernel_map_bytes + SIZE_2M - 1) / SIZE_2M;

    for (uint64_t c = 0; c < chunks; c++) {
        uint64_t chunk_va = ecv + c * SIZE_2M;
        uint64_t i4, i3, i2, i1;
        pml4_indices(chunk_va, &i4, &i3, &i2, &i1);

        uint64_t *pdpt = ensure_child(pml4, i4, &g_kernel_pdpt_pages, "kernel PDPT");
        uint64_t *pd   = ensure_child(pdpt, i3, &g_kernel_pd_pages, "kernel PD");
        uint64_t *pt   = ensure_child(pd, i2, &g_kernel_pt_pages, "kernel PT");

        for (uint64_t j = 0; j < 512; j++) {
            uint64_t va = chunk_va + j * SIZE_4K;
            uint64_t off = va - ecv;
            if (off >= g_kernel_map_bytes)
                break;
            /* 内核镜像永远是 RAM: present + write (WB, 不置 PCD/PWT)。 */
            pt[j] = (ecb + off) | PTE_PRESENT | PTE_WRITE;
        }
        (void)i1;
    }
}

/* ------------------------------------------------------------------ HHDM */

/*
 * HHDM 覆盖 [0, hhdm_limit), 优先 2 MiB 大页。
 *
 * 前提 (必须校验): PA = VA - hhdm_offset 只在 hhdm_offset % 2 MiB == 0 时能用大页。
 * 实测 0xffff800000000000 % 2 MiB == 0, 但不满足时必须退回 4 KiB 页 —— 硬用会让
 * VA 与 PA 的 2 MiB 内偏移不再相等, 每次访问都错。
 */
static void build_hhdm_map(void)
{
    uint64_t hhdm = g_bootinfo.hhdm_offset;
    uint64_t ecv = g_bootinfo.exec_virtual_base;

    if (hhdm == 0)
        panic("paging: HHDM offset unavailable; cannot build the direct map "
              "(CR3 NOT loaded)");
    if (hhdm >= ecv)
        panic("paging: HHDM offset 0x%llx is not below the kernel base 0x%llx",
              (unsigned long long)hhdm, (unsigned long long)ecv);

    /* (1) 大页前提校验 */
    g_hhdm_use_2mib = ((hhdm & MASK_2M) == 0);
    if (!g_hhdm_use_2mib) {
        /*
         * 4 KiB 回退也要求 hhdm_offset 自己 4 KiB 对齐: 否则 PA = VA - hhdm 连
         * 4 KiB 页都表达不了 (任何页大小都无解), 只能明确 panic。
         */
        if ((hhdm & MASK_4K) != 0)
            panic("paging: hhdm_offset 0x%llx is not even 4 KiB aligned; "
                  "PA = VA - hhdm_offset is not expressible with any page size "
                  "(CR3 NOT loaded)", (unsigned long long)hhdm);
        kprintf("paging: warning: hhdm_offset 0x%llx is not 2MiB aligned "
                "-> falling back to 4KiB HHDM pages\n", (unsigned long long)hhdm);
    }

    /*
     * (2) 覆盖范围: max(4 GiB, round_up_2MiB(真实 RAM 尾)), 向上取整到 2 MiB。
     *
     * 关键: 这里**不能**用 pmm_highest_phys()。它取的是所有 memmap 条目
     * max(base+length), 而 QEMU 有一个巨大的保留/MMIO 空洞 (64 位 PCI aperture,
     * 实测把值顶到 1 TiB)。用它当 limit 会白映射 1 TiB 空洞: 实测
     * limit=0x10000000000 -> hhdm[pdpt=2 pd=1024] total=1030 页, uc=524042。
     * HHDM 只需要覆盖「真实 RAM + 低端 MMIO」, 所以只看 RAM 类型条目
     * (memmap_ram_end())。
     *
     * 4 GiB 下限必须保留: LAPIC 0xfee00000 / IOAPIC 0xfec00000 / HPET 0xfed00000 /
     * framebuffer 0x80000000 全在 4 GiB 以内, 靠这条下限兜住; 顺带也覆盖了
     * 4 GiB 以下的 RSDP / ACPI_NVS / 保留区 (不是 RAM, 但确实要被访问)。
     *
     * 有意留下的代价: 将来带 >4 GiB MMIO BAR 的设备驱动不能再直接用
     * paging_phys_to_virt(), 必须显式建映射 (阶段 3+ 的 ioremap)。
     */
    uint64_t ram_end = memmap_ram_end();
    uint64_t memmap_max = pmm_highest_phys();
    /* 内核自身的物理跨度也必须在 HHDM 内 (自检第 4 项要用 hhdm+exec_physical_base)。 */
    uint64_t kernel_phys_end = g_kernel_phys + g_kernel_map_bytes;
    if (kernel_phys_end > ram_end)
        ram_end = kernel_phys_end;

    uint64_t limit = ram_end > SIZE_1G * 4ULL ? ram_end : SIZE_1G * 4ULL;
    limit = align_up(limit, SIZE_2M);

    /* 上界: 不得越过内核映射区起点 (否则 HHDM 会覆盖内核的 PML4 项)。 */
    uint64_t cap = (ecv - hhdm) & ~MASK_2M;
    if (limit > cap) {
        kprintf("paging: warning: hhdm_limit 0x%llx clamped to 0x%llx "
                "(kernel base at 0x%llx)\n",
                (unsigned long long)limit, (unsigned long long)cap,
                (unsigned long long)ecv);
        limit = cap;
    }
    if (limit == 0)
        panic("paging: HHDM range is empty (hhdm=0x%llx kernel=0x%llx)",
              (unsigned long long)hhdm, (unsigned long long)ecv);
    g_hhdm_limit = limit;

    kprintf("paging: hhdm 0x%llx limit=0x%llx pagesize=%s "
            "ram_end=0x%llx memmap_max=0x%llx(not used unless RAM)\n",
            (unsigned long long)hhdm, (unsigned long long)limit,
            g_hhdm_use_2mib ? "2MiB" : "4KiB",
            (unsigned long long)ram_end, (unsigned long long)memmap_max);

    /* (3) 填表。PD/PT 按需分配。 */
    uint64_t *pml4 = phys_to_ptr(g_pml4_phys);
    uint64_t wb = 0, uc = 0;
    uint64_t partial = 0;   /* 与 RAM 有交集但未被单个条目完整覆盖 (保守判 UC) */
    uint64_t pure_uc = 0;   /* 纯 MMIO / 空洞, 必须 UC */

    if (g_hhdm_use_2mib) {
        /*
         * 2 MiB 大页路径。hhdm_offset 2 MiB 对齐 => PA 的 2 MiB 块与 VA 的
         * 2 MiB 块一一对应 (块内偏移相等), 所以按 PA 块遍历不会错位。
         */
        uint64_t entries = limit / SIZE_2M;

        for (uint64_t i = 0; i < entries; i++) {
            uint64_t pa = i * SIZE_2M;
            uint64_t va = hhdm + pa;
            uint64_t i4, i3, i2, i1;
            pml4_indices(va, &i4, &i3, &i2, &i1);

            uint64_t *pdpt = ensure_child(pml4, i4, &g_hhdm_pdpt_pages, "hhdm PDPT");
            uint64_t *pd   = ensure_child(pdpt, i3, &g_hhdm_pd_pages, "hhdm PD");

            bool iswb = phys_range_is_wb(pa, SIZE_2M);
            if (iswb) {
                wb++;
            } else {
                uc++;
                if (phys_range_touches_wb(pa, SIZE_2M))
                    partial++;       /* RAM 交界块, 保守判 UC */
                else
                    pure_uc++;       /* MMIO / framebuffer / 空洞 */
            }

            /* UC = PCD|PWT (PAT 索引 3)。注意: 大页 PDE 的 PAT 位是 bit12, 而
               pa 已 2 MiB 对齐 (bit12=0), 所以属性就是标准的 PCD/PWT 组合。 */
            uint64_t flags = PTE_PRESENT | PTE_WRITE |
                             (iswb ? 0ULL : (PTE_PCD | PTE_PWT));
            pd[i2] = (pa & ~MASK_2M) | PTE_HUGE | flags;
            (void)i1;
        }

        kprintf("paging: hhdm attrs: wb=%llu uc=%llu (partial=%llu pure=%llu) "
                "2MiB-entries=%llu\n",
                (unsigned long long)wb, (unsigned long long)uc,
                (unsigned long long)partial, (unsigned long long)pure_uc,
                (unsigned long long)entries);
    } else {
        /*
         * 4 KiB 回退: 必须按**虚拟地址**的 2 MiB 块遍历。
         * 因为 hhdm_offset 不是 2 MiB 对齐, VA 块与 PA 块错位, 不能按 PA 遍历
         * (那样 PT 索引与 VA 对不上, 映射全歪 —— 这里正是模型验证抓到的错误)。
         * 每个 4 KiB 页单独算 PA = VA - hhdm 与缓存属性。
         */
        uint64_t va_first = hhdm & ~MASK_2M;
        uint64_t va_end = hhdm + limit;
        uint64_t blocks = align_up(va_end - va_first, SIZE_2M) / SIZE_2M;
        uint64_t mapped = 0;

        for (uint64_t b = 0; b < blocks; b++) {
            uint64_t va_blk = va_first + b * SIZE_2M;
            uint64_t i4, i3, i2, i1;
            pml4_indices(va_blk, &i4, &i3, &i2, &i1);

            uint64_t *pdpt = ensure_child(pml4, i4, &g_hhdm_pdpt_pages, "hhdm PDPT");
            uint64_t *pd   = ensure_child(pdpt, i3, &g_hhdm_pd_pages, "hhdm PD");
            uint64_t *pt   = ensure_child(pd, i2, &g_hhdm_pt_pages, "hhdm PT");

            for (uint64_t j = 0; j < 512; j++) {
                uint64_t va = va_blk + j * SIZE_4K;
                if (va < hhdm || va >= va_end)
                    continue;                     /* 只映射 [hhdm, hhdm+limit) */
                uint64_t pa = va - hhdm;
                bool iswb = phys_range_is_wb(pa, SIZE_4K);
                if (iswb) {
                    wb++;
                } else {
                    uc++;
                    if (phys_range_touches_wb(pa, SIZE_4K))
                        partial++;
                    else
                        pure_uc++;
                }
                pt[j] = pa | PTE_PRESENT | PTE_WRITE |
                        (iswb ? 0ULL : (PTE_PCD | PTE_PWT));
                mapped++;
            }
            (void)i1;
        }

        kprintf("paging: hhdm attrs: wb=%llu uc=%llu (partial=%llu pure=%llu) "
                "4KiB-pages=%llu\n",
                (unsigned long long)wb, (unsigned long long)uc,
                (unsigned long long)partial, (unsigned long long)pure_uc,
                (unsigned long long)mapped);
    }

    if (hhdm + limit <= hhdm)             /* 溢出保护 (理论上不可达) */
        panic("paging: HHDM range overflows the address space");
    if (hhdm + limit > ecv)
        panic("paging: HHDM range 0x%llx..0x%llx collides with the kernel mapping",
              (unsigned long long)hhdm, (unsigned long long)(hhdm + limit));
}

/* ------------------------------------------------------------------ 切 CR3 前的软件走表自检 */

/* 自检失败: 打印新表里这条 VA 的走表路径, 然后 panic (绝不加载 CR3)。 */
static void fail_check(int n, const char *what, uint64_t va, uint64_t got, uint64_t want)
{
    uint64_t i4, i3, i2, i1;
    pml4_indices(va, &i4, &i3, &i2, &i1);

    kprintf("paging: SELF-CHECK %d FAILED (%s)\n", n, what);
    kprintf("paging:   va=0x%llx -> 0x%llx, expected 0x%llx\n",
            (unsigned long long)va, (unsigned long long)got, (unsigned long long)want);

    uint64_t *pml4 = phys_to_ptr(g_pml4_phys);
    uint64_t e = pml4[i4];
    kprintf("paging:   pml4[%llu]=0x%llx\n", (unsigned long long)i4, (unsigned long long)e);
    if (e & PTE_PRESENT) {
        uint64_t *pdpt = phys_to_ptr(e & PTE_ADDR);
        e = pdpt[i3];
        kprintf("paging:   pdpt[%llu]=0x%llx\n", (unsigned long long)i3, (unsigned long long)e);
        if ((e & PTE_PRESENT) && !(e & PTE_HUGE)) {
            uint64_t *pd = phys_to_ptr(e & PTE_ADDR);
            e = pd[i2];
            kprintf("paging:   pd[%llu]=0x%llx\n", (unsigned long long)i2, (unsigned long long)e);
            if ((e & PTE_PRESENT) && !(e & PTE_HUGE)) {
                uint64_t *pt = phys_to_ptr(e & PTE_ADDR);
                kprintf("paging:   pt[%llu]=0x%llx\n",
                        (unsigned long long)i1, (unsigned long long)pt[i1]);
            }
        }
    }

    panic("paging: software walk self-check %d failed (%s); CR3 NOT loaded", n, what);
}

/*
 * 用**新表**做 5 项软件走表自检。这是唯一能在还活着的时候发现坏映射的手段:
 * 一旦 CR3 载入坏表, 连 panic 都打不出来 (三重故障)。
 *
 *   1. translate(exec_virtual_base) == exec_physical_base  —— **精确相等**
 *      (正是这一条抓 "内核物理基址非 2 MiB 对齐却硬用大页" 的偏差)
 *   2. translate(当前 RSP) != 0                (RSP 在内核 .bss 自有栈内)
 *   3. translate(某个内核函数地址) == exec_physical_base + 偏移
 *   4. translate(hhdm_offset + exec_physical_base) != 0 且精确等于 exec_physical_base
 *      (HHDM 侧也做精确校验: 2 MiB 页下 PA 必须原样返回)
 *   5. translate(g_bootinfo.fb_address) != 0   (framebuffer 经 HHDM 可访问)
 */
static void software_selfcheck(void)
{
    uint64_t ecb = g_kernel_phys;
    uint64_t ecv = g_bootinfo.exec_virtual_base;
    uint64_t hhdm = g_bootinfo.hhdm_offset;
    uint64_t t;

    /* --- 1) 内核虚拟基址 -> 内核物理基址, 必须精确相等 --- */
    t = walk_table(g_pml4_phys, ecv);
    if (t != ecb)
        fail_check(1, "kernel base PA mismatch (2MiB-alignment trap)", ecv, t, ecb);

    /* --- 2) 当前栈指针必须已被新表映射 --- */
    uint64_t rsp;
    __asm__ volatile ("mov %%rsp, %0" : "=r"(rsp));
    t = walk_table(g_pml4_phys, rsp);
    if (t == 0)
        fail_check(2, "current RSP is not mapped by the new tables", rsp, t, 1);

    /* --- 3) 内核里的一个函数地址 -> ecb + 偏移 --- */
    uint64_t fn = (uint64_t)(uintptr_t)(void *)&paging_init;
    uint64_t fn_expect = (fn >= ecv) ? (ecb + (fn - ecv)) : 0;
    t = walk_table(g_pml4_phys, fn);
    if (fn_expect == 0 || t != fn_expect)
        fail_check(3, "kernel function address PA mismatch", fn, t, fn_expect);

    /* --- 4) HHDM 侧: 内核物理基址的 HHDM 别名 --- */
    uint64_t hva = hhdm + ecb;
    t = walk_table(g_pml4_phys, hva);
    if (t == 0)
        fail_check(4, "HHDM alias of the kernel physical base is not mapped", hva, t, ecb);
    if (t != ecb)
        fail_check(4, "HHDM alias of the kernel physical base maps to the wrong PA",
                   hva, t, ecb);

    /* --- 5) framebuffer (HHDM 虚拟地址) 必须可翻译 --- */
    if (g_bootinfo.fb_available && g_bootinfo.fb_address != NULL) {
        uint64_t fb = (uint64_t)(uintptr_t)g_bootinfo.fb_address;
        t = walk_table(g_pml4_phys, fb);
        if (t == 0)
            fail_check(5, "framebuffer address is not mapped by the new tables", fb, t, 1);
        kprintf("paging: walk-check 5/5 ok [1] 0x%llx->0x%llx [2] rsp=0x%llx->0x%llx "
                "[3] fn=0x%llx->0x%llx [4] 0x%llx->0x%llx [5] fb=0x%llx->0x%llx\n",
                (unsigned long long)ecv, (unsigned long long)ecb,
                (unsigned long long)rsp, (unsigned long long)walk_table(g_pml4_phys, rsp),
                (unsigned long long)fn, (unsigned long long)walk_table(g_pml4_phys, fn),
                (unsigned long long)hva, (unsigned long long)walk_table(g_pml4_phys, hva),
                (unsigned long long)fb, (unsigned long long)t);
    } else {
        kprintf("paging: walk-check 4/4 ok [1] 0x%llx->0x%llx [2] rsp=0x%llx->0x%llx "
                "[3] fn=0x%llx->0x%llx [4] 0x%llx->0x%llx [5] fb=none, skipped\n",
                (unsigned long long)ecv, (unsigned long long)ecb,
                (unsigned long long)rsp, (unsigned long long)walk_table(g_pml4_phys, rsp),
                (unsigned long long)fn, (unsigned long long)walk_table(g_pml4_phys, fn),
                (unsigned long long)hva, (unsigned long long)walk_table(g_pml4_phys, hva));
    }
}

/* ------------------------------------------------------------------ 初始化 */

void paging_init(void)
{
    if (g_initialized) {
        kprintf("[paging] warning: paging_init called twice, ignored\n");
        return;
    }
    if (pmm_highest_phys() == 0)
        panic("paging: pmm not initialized (pmm_highest_phys() == 0)");

    /*
     * NX 位 (PTE bit 63) 只有在 EFER.NXE=1 时才合法。不能指望 bootloader 替我们
     * 开: 一旦它是 0, 任何带 NX 的页表项都会引发 reserved-bit fault, 症状看起来
     * 像"页表建错了"(阶段 4 的 elf.c 会给非可执行段置 NX)。所以在**建表之前**
     * 显式打开并回读确认 —— 三行代码永久消除这类"指向完全无关地方"的不确定性。
     */
    uint64_t efer = rdmsr(MSR_IA32_EFER);
    if ((efer & (1ull << 11)) == 0) {
        wrmsr(MSR_IA32_EFER, efer | (1ull << 11));
        kprintf("paging: warning: EFER.NXE was off -> enabled (efer was 0x%llx)\n",
                (unsigned long long)efer);
    }
    if ((rdmsr(MSR_IA32_EFER) & (1ull << 11)) == 0)
        panic("paging: EFER.NXE could not be enabled; PTE_NX (bit 63) would be a "
              "reserved bit and every NX mapping would fault");
    kprintf("paging: EFER.NXE=1 (PTE bit63 usable)\n");

    /* 全新 PML4 (pmm 返回已清零的页, 所有项 not-present)。 */
    g_pml4_phys = pmm_alloc_page();
    if (g_pml4_phys == 0)
        panic("paging: cannot allocate the PML4 page (CR3 NOT loaded)");
    g_pml4_pages = 1;

    build_kernel_map();     /* 4 KiB 精确页, 见文件头: 绝不能用 2 MiB 大页 */
    build_hhdm_map();       /* 2 MiB 大页 (前提已校验), 否则退回 4 KiB */

    /* 必需诊断行 1: 报告内核映射的真实物理基址与对齐余数 (selftest grep
       "2MiB-aligned=")。打印在切 CR3 之前, 这样自检失败时也看得到建了什么。 */
    uint64_t off2m = g_kernel_phys & MASK_2M;
    kprintf("paging: kernel phys 0x%llx (2MiB-aligned=%s off=0x%llx) -> 4KiB pages, "
            "span=0x%llx pt_pages=%llu\n",
            (unsigned long long)g_kernel_phys,
            off2m == 0 ? "yes" : "no",
            (unsigned long long)off2m,
            (unsigned long long)g_kernel_span,
            (unsigned long long)g_kernel_pt_pages);

    uint64_t total_pages = g_pml4_pages + g_kernel_pdpt_pages + g_kernel_pd_pages +
                           g_kernel_pt_pages + g_hhdm_pdpt_pages + g_hhdm_pd_pages +
                           g_hhdm_pt_pages;
    kprintf("paging: table pages: total=%llu pml4=%llu kernel[pdpt=%llu pd=%llu pt=%llu] "
            "hhdm[pdpt=%llu pd=%llu pt=%llu]\n",
            (unsigned long long)total_pages, (unsigned long long)g_pml4_pages,
            (unsigned long long)g_kernel_pdpt_pages,
            (unsigned long long)g_kernel_pd_pages,
            (unsigned long long)g_kernel_pt_pages,
            (unsigned long long)g_hhdm_pdpt_pages,
            (unsigned long long)g_hhdm_pd_pages,
            (unsigned long long)g_hhdm_pt_pages);

    /*
     * ================= 切 CR3 前最后一道 (也是唯一一道) 防线 =================
     * 软件走表自检。任一不符 -> 打印 + panic, 绝不执行下面的 write_cr3。
     * 因为坏表一旦载入, 连 panic 的输出都发不出来 (三重故障)。
     */
    software_selfcheck();

    uint64_t want = g_pml4_phys;
    write_cr3(want);
    uint64_t got = read_cr3() & PTE_ADDR;
    if (got != want)
        panic("paging: CR3 readback mismatch (wrote 0x%llx, read 0x%llx)",
              (unsigned long long)want, (unsigned long long)got);

    g_initialized = true;

    /* 必需诊断行 2 (selftest grep "paging: switched")。 */
    kprintf("paging: switched cr3=0x%llx hhdm=0x%llx limit=0x%llx\n",
            (unsigned long long)got,
            (unsigned long long)g_bootinfo.hhdm_offset,
            (unsigned long long)g_hhdm_limit);
}

/* ------------------------------------------------------------------ 查询接口 */

uint64_t paging_phys_to_virt(uint64_t phys)
{
    return phys + g_bootinfo.hhdm_offset;
}

uint64_t paging_virt_to_phys(uint64_t virt)
{
    return paging_translate(virt);
}

uint64_t paging_get_cr3(void)
{
    return g_pml4_phys ? g_pml4_phys : (read_cr3() & PTE_ADDR);
}

uint64_t paging_hhdm_limit(void)
{
    return g_hhdm_limit;
}

uint64_t paging_kernel_phys(void)
{
    return g_kernel_phys;
}

uint64_t paging_kernel_span(void)
{
    return g_kernel_span;
}

/* ===========================================================================
 * 阶段 4: 任意 PML4 上的映射原语 (声明见 paging.h 的"阶段 4 追加"一节)
 *
 * 与上面的内核映射不同, 下面这几个函数作用在**调用方指定的 PML4** 上, 而不是当前
 * CR3 —— exec/init 靠它在"新地址空间"里先把程序装好, 全部成功之后才切 CR3;
 * 中途失败时旧地址空间毫发无损 (不会有"换到一半发现段坏了"的处境)。
 *
 * 约定: 这里只处理 4 KiB 叶子。用户半区本来就不会有预先存在的大页; 真遇到大页
 * 直接返回错误, 绝不静默拆页 (拆页要复制 512 项, 还得处理 TLB, 静默做等于埋雷)。
 * =========================================================================== */

/*
 * 叶子级允许调用方指定的位。其余位 (Huge / 地址位 / 保留位) 一律拒绝:
 * 静默把未知位丢掉, 调用方会以为属性生效了, 而属性错了只在用户态才暴露。
 */
#define PTE_CALLER_BITS (PTE_PRESENT | PTE_WRITE | PTE_USER | PTE_PWT | PTE_PCD | \
                         PTE_ACCESSED | PTE_DIRTY | PTE_NX)

/* 用户半区合法性: [VSPACE_MIN_ADDR, VSPACE_USER_TOP)。低页 0 一律拒绝。 */
static bool va_is_user(uint64_t va)
{
    return va >= VSPACE_MIN_ADDR && va < VSPACE_USER_TOP;
}

uint64_t paging_kernel_pml4_phys(void)
{
    /* 根表物理地址在 paging_init() 里就存进了文件级 static (阶段 2 起如此)。 */
    return g_pml4_phys;
}

void paging_clone_kernel_half(uint64_t dst_pml4_phys, uint64_t src_pml4_phys)
{
    /*
     * 只在 paging_init() 之后调用。dst/src 为 0 说明调用时序错了 —— 那样建出来的
     * 新地址空间没有内核映射, 切过去就是三重故障, 所以明确 panic 而不是返回半成品。
     */
    if (dst_pml4_phys == 0 || src_pml4_phys == 0)
        panic("paging: clone_kernel_half without a kernel PML4 "
              "(dst=0x%llx src=0x%llx): paging_init() not run?",
              (unsigned long long)dst_pml4_phys, (unsigned long long)src_pml4_phys);

    uint64_t *dst = phys_to_ptr(dst_pml4_phys);
    const uint64_t *src = phys_to_ptr(src_pml4_phys);

    /* 只复制**表项**: 内核半区的 PDPT/PD/PT 是各地址空间共享的, 不做深拷贝。 */
    for (uint64_t i = 256; i < 512; i++)
        dst[i] = src[i];
}

/*
 * 目标表就是当前 CR3 时冲刷 TLB。
 *
 * 平时我们只在"还没切过去"的新地址空间里建表 (此时不需要冲刷); 但中间层入口的
 * U/S 升级影响的是整片区域, 逐页 invlpg 覆盖不全, 所以直接 CR3 重载做完整冲刷。
 */
static void tlb_sync_if_current(uint64_t pml4_phys)
{
    if ((read_cr3() & PTE_ADDR) == pml4_phys)
        write_cr3(read_cr3());
}

/*
 * 取 table[index] 指向的子表; 不存在就分配一张 (pmm 返回已清零页)。
 * 返回 NULL 时 *err 给出负错误码。
 *
 * need_user: 中间层入口也要带 U/S=1 —— **U/S 是逐级相与的**: 只要 PML4/PDPT/PD
 * 里任何一层的入口缺 U/S, 叶子就算标了 PTE_USER, 用户态照样访问不到。所以:
 *   - 新建的中间层按 need_user 带上 U/S;
 *   - 已存在的入口若缺 U/S 而本次需要用户可达, 就地把该位补上, 并打一行日志
 *     (否则将来"某进程莫名其妙访问不到自己的页"极难定位)。
 */
static uint64_t *descend_or_alloc(uint64_t *table, uint64_t index, bool need_user,
                                  const char *level, int *err)
{
    uint64_t e = table[index];

    if (e & PTE_PRESENT) {
        if (e & PTE_HUGE) {
            /* 用户半区不该有预先存在的大页: 明确报错, 绝不静默拆页。 */
            *err = BANIX_EINVAL;
            return NULL;
        }
        if (need_user && !(e & PTE_USER)) {
            table[index] = e | PTE_USER;
            kprintf("paging: note: upgraded existing %s[%llu] entry to U/S=1 "
                    "(was 0x%llx) so the user leaf is reachable\n",
                    level, (unsigned long long)index, (unsigned long long)e);
        }
        return phys_to_ptr(e & PTE_ADDR);
    }

    uint64_t phys = pmm_alloc_page();
    if (phys == 0) {
        *err = BANIX_ENOMEM;
        return NULL;
    }
    table[index] = phys | PTE_PRESENT | PTE_WRITE | (need_user ? PTE_USER : 0);
    return phys_to_ptr(phys);
}

int paging_map_page(uint64_t pml4_phys, uint64_t va, uint64_t pa, uint64_t flags)
{
    if (pml4_phys == 0 || (pml4_phys & MASK_4K) != 0)
        return BANIX_EINVAL;
    if ((va & MASK_4K) != 0 || (pa & MASK_4K) != 0 || pa == 0)
        return BANIX_EINVAL;
    if (!va_is_user(va))
        return BANIX_EINVAL;
    if ((flags & ~PTE_CALLER_BITS) != 0)
        return BANIX_EINVAL;

    uint64_t i4, i3, i2, i1;
    pml4_indices(va, &i4, &i3, &i2, &i1);

    bool user = (flags & PTE_USER) != 0;
    int err = BANIX_OK;

    uint64_t *pdpt = descend_or_alloc(phys_to_ptr(pml4_phys), i4, user, "PML4", &err);
    if (pdpt == NULL)
        return err;
    uint64_t *pd = descend_or_alloc(pdpt, i3, user, "PDPT", &err);
    if (pd == NULL)
        return err;
    uint64_t *pt = descend_or_alloc(pd, i2, user, "PD", &err);
    if (pt == NULL)
        return err;

    /*
     * 叶子。重映射同一个 VA 会**覆盖**旧表项, 但不归还旧物理页 —— 物理页的所有权
     * 属于调用方 (unmap 同理)。需要"必须未映射"语义的调用方自己先 query。
     */
    pt[i1] = (pa & PTE_ADDR) | (flags & ~PTE_PRESENT) | PTE_PRESENT;

    tlb_sync_if_current(pml4_phys);
    return BANIX_OK;
}

/*
 * 在指定的 PML4 上走表取"叶子表项本身的 HHDM 指针" (不分配任何页)。
 * 失败返回 NULL 并把负错误码写进 *err。只处理 4 KiB 叶子; 路径上遇到大页 ->
 * BANIX_EINVAL (不静默拆页)。
 */
static uint64_t *leaf_slot(uint64_t pml4_phys, uint64_t va, int *err)
{
    uint64_t i4, i3, i2, i1;
    pml4_indices(va, &i4, &i3, &i2, &i1);

    uint64_t e = phys_to_ptr(pml4_phys)[i4];
    if (!(e & PTE_PRESENT))
        goto absent;

    e = phys_to_ptr(e & PTE_ADDR)[i3];
    if (!(e & PTE_PRESENT))
        goto absent;
    if (e & PTE_HUGE)
        goto huge;

    e = phys_to_ptr(e & PTE_ADDR)[i2];
    if (!(e & PTE_PRESENT))
        goto absent;
    if (e & PTE_HUGE)
        goto huge;

    {
        uint64_t *pt = phys_to_ptr(e & PTE_ADDR);
        if (!(pt[i1] & PTE_PRESENT))
            goto absent;
        *err = BANIX_OK;
        return &pt[i1];
    }

absent:
    *err = BANIX_ENOENT;
    return NULL;
huge:
    *err = BANIX_EINVAL;
    return NULL;
}

int paging_unmap_page(uint64_t pml4_phys, uint64_t va)
{
    if (pml4_phys == 0 || (pml4_phys & MASK_4K) != 0)
        return BANIX_EINVAL;
    if ((va & MASK_4K) != 0 || !va_is_user(va))
        return BANIX_EINVAL;

    int err = BANIX_OK;
    uint64_t *slot = leaf_slot(pml4_phys, va, &err);
    if (slot == NULL)
        return err;

    /* 只清叶子: 中间层页表页归地址空间所有, 由 vspace_destroy() 统一回收。 */
    *slot = 0;

    tlb_sync_if_current(pml4_phys);
    return BANIX_OK;
}

int paging_query_page(uint64_t pml4_phys, uint64_t va,
                      uint64_t *pa_out, uint64_t *flags_out)
{
    if (pml4_phys == 0 || (pml4_phys & MASK_4K) != 0)
        return BANIX_EINVAL;
    if ((va & MASK_4K) != 0 || !va_is_user(va))
        return BANIX_EINVAL;

    int err = BANIX_OK;
    uint64_t *slot = leaf_slot(pml4_phys, va, &err);
    if (slot == NULL)
        return err;

    /*
     * 完整 flags (含 PTE_USER / PTE_NX): copy_from_user 正是靠它确认"这一页确实
     * 属于用户且可读写"。地址位与 flags 位之间正好是 PTE_ADDR 的补集。
     */
    if (pa_out != NULL)
        *pa_out = *slot & PTE_ADDR;
    if (flags_out != NULL)
        *flags_out = *slot & ~PTE_ADDR;
    return BANIX_OK;
}
