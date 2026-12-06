/*
 * Banix — 用户地址空间 (阶段 4)
 *
 * 一个 vspace 就是一棵 4 级页表: 内核高半区 (PML4[256..511]: HHDM + 内核镜像) 由
 * 所有地址空间**共享**, 用户半区 (PML4[0..255]) 各自独立。共享靠
 * paging_clone_kernel_half() 只复制表项实现, 代价 0 页。
 *
 * 本文件只做三件事:
 *   1. 建/销地址空间 (建表页、共享内核半区、释放用户半区的全部页);
 *   2. 把 vspace 上的映射请求转发给 paging_*_page (它们作用在指定 PML4 上);
 *   3. 提供原子性的 vspace_map_range()。
 *
 * ============================ 销毁的"释放集合"必须精确 ============================
 * vspace_destroy() 释放:
 *     - 用户半区里所有**已映射的用户数据页** (叶子表项指向的物理页);
 *     - 用户半区里的**全部中间层页表页** (PDPT / PD / PT);
 *     - 根表页本身。
 * 而内核半区指向的 PDPT/PD/PT 是**各进程共享的**, 绝不能碰 —— 多释放一个页,
 * 受害的可能是另一个进程甚至内核自己, 而这类 bug 编译期完全抓不到。所以:
 *     - 遍历严格限定在 PML4[0..255];
 *     - 释放顺序是"数据页 -> 表页 -> 根表", 绝不走已经归还的表;
 *     - "少释放"会泄漏, "多释放"会踩别人: 两者都由宿主机测试的 PMM 前后对账
 *       与 Python 模型交叉验证兜住 (见 build\scratch-p4mm\ 里的测试)。
 * ==================================================================================
 */

#include <kernel/vspace.h>

#include <banix/error.h>
#include <kernel/io.h>          /* read_cr3 / write_cr3 */
#include <kernel/kheap.h>
#include <kernel/kprintf.h>
#include <kernel/kstring.h>     /* memcpy: 阶段 7 的 clone 急拷贝 */
#include <kernel/paging.h>
#include <kernel/panic.h>
#include <kernel/pmm.h>
#include <kernel/vfs.h>         /* L1a-T1: VMA_FILE 用 vfs_lseek + vfs_read 灌内容 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* 页表项里的物理地址域 (paging.h 没有导出这个掩码, 它是 paging.c 的内部约定)。 */
#define PTE_ADDR_MASK 0x000FFFFFFFFFF000ULL

/*
 * C2/C6 的**编译期契约** (L1a): 把上限的"重算"钉在编译期, 而不是靠注释 —— 谁把栈上限
 * 改回 64 KiB, 或者把 mmap 起始窗口抬到栈底之上, 这里立刻编不过。
 *   - C2: 栈至少 8 MiB (bash/python 的用量; 64 KiB 实测不够);
 *   - C6: 匿名区 (brk/mmap) 的上界仍是 VSPACE_STACK_TOP, 而 mmap 扫描窗口的起点必须
 *     **低于栈底** (VSPACE_STACK_TOP - VSPACE_STACK_MAX), 否则"匿名区不得长进栈区"这条
 *     规则就没有可用的地址空间了。两者相向而行: 栈越大, 匿名区可用的最高地址越低。
 */
#define VSPACE_MMAP_SCAN_BASE 0x0000000010000000ull
_Static_assert(VSPACE_STACK_MAX >= 8ull * 1024ull * 1024ull,
               "C2: VSPACE_STACK_MAX 必须 >= 8 MiB (64 KiB 对 bash/python 不够)");
_Static_assert(VSPACE_STACK_TOP - VSPACE_STACK_MAX > VSPACE_MMAP_SCAN_BASE,
               "C6: 栈底必须高于 mmap 扫描窗口的起点");
_Static_assert(VSPACE_STACK_TOP - VSPACE_STACK_MAX >= VSPACE_MIN_ADDR,
               "C6: 栈底必须仍在用户区之内");

/* PDPTE/PDE 的 PS 位: 1 GiB / 2 MiB 大页。阶段 4 的用户半区不会出现它们, 但
   销毁路径必须能识别出来 (宁可警告也不能把大页基址当普通页乱放)。 */
#define PTE_HUGE      0x080ULL

#define TABLE_ENTRIES 512u

/* 一页的字节数 (paging.h 没导出, 这里按 x86_64 4 KiB 页固定)。 */
#define VSPACE_PAGE_SIZE 4096ull

/* 用户半区占 PML4 的前 256 项。 */
#define VSPACE_PML4_USER_ENTRIES 256u

/* 阶段 7: VMA 表复位 (定义在文件末尾的匿名区一节, create/destroy 都要用)。 */
static void vma_table_reset(struct vspace *vs);

static uint64_t pte_addr(uint64_t e)
{
    return e & PTE_ADDR_MASK;
}

/* 页表页的访问一律经 HHDM —— 与 paging.c 完全一致的约定。 */
static uint64_t *table_at(uint64_t phys)
{
    return (uint64_t *)(uintptr_t)paging_phys_to_virt(phys);
}

/* ------------------------------------------------------------------ 建 / 销 */

struct vspace *vspace_create_user(void)
{
    uint64_t root = pmm_alloc_page();
    if (root == 0)
        return NULL;

    /*
     * 共享内核高半区。src == 0 (paging_init 没跑) 时该函数会 panic: 那种情况下
     * 建出来的地址空间切过去就是三重故障, 明确死在这里比留个定时炸弹好。
     */
    paging_clone_kernel_half(root, paging_kernel_pml4_phys());

    struct vspace *vs = kmalloc(sizeof(*vs));
    if (vs == NULL) {
        pmm_free_page(root);
        return NULL;
    }

    vs->pml4_phys = root;
    vs->owner = NULL;
    /* 阶段 7: VMA 表必须是干净的空表 (kmalloc 不保证清零)。 */
    vma_table_reset(vs);
    return vs;
}

/* 释放一张 PT 下挂的全部用户数据页 (不含 PT 页本身)。
 *
 * 真机 panic 定位到过本函数 (cr2 与 rip 只差高 32 位 ⇒ 返回槽里被写进了 32 位值)。
 * 本函数自身**没有任何 32 位写/截断**: 它只读 `pt[l]`(uint64)、用 64 位掩码 pte_addr()、
 * 调 pmm_free_page —— 没有结构体写、没有 memset、没有 (int)/(uint32_t) 强转。
 * 所以"被零扩展的返回地址"是**别人写进这个栈槽**的, 本函数只是弹出它的那一个。
 * 为此在 VMAFILE_TRACE 下打印入口/出口的 rbp 与返回槽 [rbp+8]: 入口对、出口不对
 * ⇒ 写手在本函数**的调用链里**(含被调用的 pmm_free_page 帧); 入口就已经不对
 * ⇒ 写手在本函数之前。 */
static void free_pt_leaves(uint64_t pt_phys)
{
    uint64_t *pt = table_at(pt_phys);

#ifdef VMAFILE_TRACE
    uint64_t rbp_in = 0, ret_in = 0;
    __asm__ __volatile__("mov %%rbp, %0" : "=r"(rbp_in));
    ret_in = *(volatile uint64_t *)(uintptr_t)(rbp_in + 8);
    kprintf("[pt] free_pt_leaves enter pt=0x%lx rbp=0x%lx ret=0x%lx\n",
            (unsigned long)pt_phys, (unsigned long)rbp_in, (unsigned long)ret_in);
#endif

    for (uint64_t l = 0; l < TABLE_ENTRIES; l++) {
        uint64_t e = pt[l];
        if ((e & PTE_PRESENT) == 0)
            continue;
        /* 注意: 在 PT 这一级 bit 7 是 PAT 而不是 PS, 所以这里不存在"大页"分支。 */
        pmm_free_page(pte_addr(e));
    }

#ifdef VMAFILE_TRACE
    {
        uint64_t rbp_out = 0, ret_out = 0;
        __asm__ __volatile__("mov %%rbp, %0" : "=r"(rbp_out));
        ret_out = *(volatile uint64_t *)(uintptr_t)(rbp_out + 8);
        kprintf("[pt] free_pt_leaves exit  rbp=0x%lx ret=0x%lx (entry rbp=0x%lx ret=0x%lx)\n",
                (unsigned long)rbp_out, (unsigned long)ret_out,
                (unsigned long)rbp_in, (unsigned long)ret_in);
    }
#endif
}

/* 释放一张 PD 下的全部 PT 页与叶子数据页 (不含 PD 页本身)。 */
static void free_pd(uint64_t pd_phys)
{
    uint64_t *pd = table_at(pd_phys);

    for (uint64_t k = 0; k < TABLE_ENTRIES; k++) {
        uint64_t e = pd[k];
        if ((e & PTE_PRESENT) == 0)
            continue;
        if (e & PTE_HUGE) {
            /*
             * 2 MiB 大页: 它背后是 512 个连续页, 但我们无从知道那些页当初是怎么
             * 分配的 (甚至可能不是 PMM 的页)。不猜、不乱放 —— 明确警告并跳过。
             * 阶段 4 的建表路径永远不会产生这种叶子。
             */
            kprintf("vspace: warning: 2MiB huge leaf in user half (pa=0x%llx) left alone\n",
                    (unsigned long long)pte_addr(e));
            continue;
        }
        free_pt_leaves(pte_addr(e));      /* 先放数据页 */
        pmm_free_page(pte_addr(e));       /* 再放 PT 页 */
    }
}

/* 释放一张 PDPT 下的全部 PD 页 (及其下挂的一切), 不含 PDPT 页本身。 */
static void free_pdpt(uint64_t pdpt_phys)
{
    uint64_t *pdpt = table_at(pdpt_phys);

    for (uint64_t j = 0; j < TABLE_ENTRIES; j++) {
        uint64_t e = pdpt[j];
        if ((e & PTE_PRESENT) == 0)
            continue;
        if (e & PTE_HUGE) {
            kprintf("vspace: warning: 1GiB huge leaf in user half (pa=0x%llx) left alone\n",
                    (unsigned long long)pte_addr(e));
            continue;
        }
        free_pd(pte_addr(e));
        pmm_free_page(pte_addr(e));       /* PD 页 */
    }
}

void vspace_destroy(struct vspace *vs)
{
    if (vs == NULL)
        return;

    uint64_t root = vs->pml4_phys;

    if (root == 0) {                       /* 半初始化的对象: 只回收结构体本身 */
        vma_table_reset(vs);
        kfree(vs);
        return;
    }

    /*
     * 硬性安全约束 (vspace.h / reap.h): 绝不能销毁 CR3 正指着的地址空间。
     * 它要释放根页表; 一旦释放, 下一次 TLB 未命中/page walk 就会去读已回收的
     * 内存 -> 三重故障, 而且什么都打印不出来。宁可在这里明确 panic。
     */
    if (vspace_current_pml4() == root)
        panic("vspace_destroy: refusing to destroy the address space CR3 points at "
              "(pml4=0x%llx); call from another context (kthread_join / idle reap)",
              (unsigned long long)root);

    uint64_t *pml4 = table_at(root);

    /* 严格限定用户半区: PML4[256..511] 是各进程共享的内核映射, 绝不能碰。 */
    for (uint64_t i = 0; i < 256; i++) {
        uint64_t e4 = pml4[i];
        if ((e4 & PTE_PRESENT) == 0)
            continue;
        if (e4 & PTE_HUGE) {               /* PML4 这一级没有 PS 位, 只可能是坏表 */
            kprintf("vspace: warning: PML4[%llu] has a bogus huge bit; skipped\n",
                    (unsigned long long)i);
            continue;
        }
        free_pdpt(pte_addr(e4));
        pmm_free_page(pte_addr(e4));       /* PDPT 页 */
    }

    pmm_free_page(root);                   /* 最后放根表页 */
    /* 阶段 7: 清空 VMA 表 —— vmas[] 挂在结构体上随 kfree 一起走, 但 nvmas 归零,
       免得一个已归还的槽位被后来者当成有效区间。 */
    vma_table_reset(vs);
    kfree(vs);
}

/* ------------------------------------------------------------------ 映射转发 */

/* 内核半区/空 vspace 一律拒绝 (内核半区的映射归 paging.c 与所有地址空间共享)。 */
static int check_user_vspace(struct vspace *vs, uint64_t va, bool check_va)
{
    if (vs == NULL || vs->pml4_phys == 0)
        return BANIX_EINVAL;
    if (check_va && va >= VSPACE_USER_TOP)
        return BANIX_EINVAL;
    return BANIX_OK;
}

int vspace_map(struct vspace *vs, uint64_t va, uint64_t pa, uint64_t flags)
{
    int rc = check_user_vspace(vs, va, true);
    if (rc != BANIX_OK)
        return rc;
    return paging_map_page(vs->pml4_phys, va, pa, flags);
}

int vspace_unmap(struct vspace *vs, uint64_t va)
{
    int rc = check_user_vspace(vs, va, true);
    if (rc != BANIX_OK)
        return rc;
    return paging_unmap_page(vs->pml4_phys, va);
}

int vspace_query(struct vspace *vs, uint64_t va, uint64_t *pa_out, uint64_t *flags_out)
{
    int rc = check_user_vspace(vs, va, true);
    if (rc != BANIX_OK)
        return rc;
    return paging_query_page(vs->pml4_phys, va, pa_out, flags_out);
}

/*
 * 建映射的**唯一实现**。`pa_out` 是可选"记录本次每页 PA"的数组 (P0-1)：
 * 之所以需要它，是因为 mmap 的 VMA_FILE 路径在其后还要按页往这些页里灌文件内容，
 * 而**不该**依赖 `paging_query_page` 去把刚建好的页再查一遍 —— 真机上那次查询返回了
 * 非 0 (见 line B 的现场)，把一个"刚映射的页查不到"的问题变成了 mmap 的 -EINVAL。
 * 记录 PA 让"刚建的页"由**建它的代码**直接交出来，不经过任何二次 walk。
 * 仍然只有这一份映射/回滚逻辑：公开的 vspace_map_range() 就是下面的薄包装。
 */
static int map_range_impl(struct vspace *vs, uint64_t va, size_t len, uint64_t flags,
                          uint64_t *pa_out, uint64_t pa_cap)
{
    if (vs == NULL || vs->pml4_phys == 0)
        return BANIX_EINVAL;
    if (len == 0)                          /* 空区间是调用方的错, 不静默成功 */
        return BANIX_EINVAL;
    if ((va & 0xFFFull) != 0)
        return BANIX_EINVAL;
    if (va >= VSPACE_USER_TOP)
        return BANIX_EINVAL;

    uint64_t bytes = (uint64_t)len;
    uint64_t pages = bytes / 4096u + ((bytes % 4096u) != 0 ? 1u : 0u);

    /* 整段必须留在用户半区 (先算页数再判上界, 避免 va + pages*4096 溢出)。 */
    if (pages > (VSPACE_USER_TOP - va) / 4096u)
        return BANIX_EINVAL;

    /*
     * 原子性的第一半: 先确认整段**都还没映射**。
     * 这样 (1) 不会覆盖调用方已有的映射, (2) 失败回滚时"本次映射了哪些页"是
     * 精确已知的 —— 只按前缀回滚, 绝不会误伤别的映射。
     */
    for (uint64_t i = 0; i < pages; i++) {
        int rc = paging_query_page(vs->pml4_phys, va + i * 4096u, NULL, NULL);
        if (rc != BANIX_ENOENT)
            return BANIX_EINVAL;           /* 已映射 (或参数/表结构有问题) */
    }

    /* 原子性的第二半: 逐页建映射; 任意一页失败就把本次已映射的前缀全部撤销。 */
    uint64_t mapped = 0;
    int rc = BANIX_OK;

    for (uint64_t i = 0; i < pages; i++) {
        uint64_t page_va = va + i * 4096u;

        uint64_t pa = pmm_alloc_page();    /* pmm 保证已清零 */
        if (pa == 0) {
            rc = BANIX_ENOMEM;
            break;
        }

        rc = paging_map_page(vs->pml4_phys, page_va, pa, flags);
        if (rc != BANIX_OK) {
            pmm_free_page(pa);             /* 这一页还没进页表, 直接归还 */
            break;
        }
        if (pa_out != NULL && i < pa_cap)
            pa_out[i] = pa;                /* P0-1: 把"建它的代码知道的那个 PA"交出去 */
        mapped++;
    }

    if (rc != BANIX_OK) {
        /*
         * 回滚前缀。顺序必须"先 unmap 再归还 PMM": 页表里还指着它的时候归还,
         * 并发的 page walk 就可能读到已经被别人复用的内存。
         * 中间层页表页不回滚 —— 它们属于这个地址空间, 由 vspace_destroy() 统一
         * 回收 (留着不泄漏, 见文件头)。
         */
        for (uint64_t i = 0; i < mapped; i++) {
            uint64_t page_va = va + i * 4096u;
            uint64_t pa = 0;

            if (paging_query_page(vs->pml4_phys, page_va, &pa, NULL) != BANIX_OK) {
                kprintf("vspace: rollback: 0x%lx unexpectedly unmapped\n",
                        (unsigned long)page_va);
                continue;
            }
            paging_unmap_page(vs->pml4_phys, page_va);
            if (pa != 0)
                pmm_free_page(pa);
        }
        /* 记录数组也不能留"看起来还有页"的残值。 */
        if (pa_out != NULL) {
            for (uint64_t i = 0; i < pa_cap; i++)
                pa_out[i] = 0;
        }
        kprintf("vspace: map_range(0x%lx, %lu pages) failed (%d); rolled back %lu page(s)\n",
                (unsigned long)va, (unsigned long)pages, rc, (unsigned long)mapped);
    }

    return rc;
}

int vspace_map_range(struct vspace *vs, uint64_t va, size_t len, uint64_t flags)
{
    return map_range_impl(vs, va, len, flags, NULL, 0);
}

/* ------------------------------------------------------------------ 切换 */

void vspace_switch(struct vspace *vs)
{
    uint64_t target = (vs != NULL) ? vs->pml4_phys : paging_kernel_pml4_phys();

    /* CR3 = 0 会立刻三重故障; 这是调用方/时序错误, 明确死在这里。 */
    if (target == 0)
        panic("vspace_switch: no target PML4 (vs=%p, kernel root=0x%llx) - "
              "paging_init() not run?",
              (const void *)vs, (unsigned long long)paging_kernel_pml4_phys());

    /* 切到同一棵树就什么都不做 (省掉一次完整 TLB 冲刷)。 */
    if (target == vspace_current_pml4())
        return;

    write_cr3(target);
}

uint64_t vspace_current_pml4(void)
{
    return read_cr3() & PTE_ADDR_MASK;     /* 去掉 PCID 低位 */
}

/* ==================================================================================
 * 阶段 7: 匿名区 (VMA) 与按需分页
 *
 * 契约见 vspace.h 的"阶段 7"一节。这里记录实现上的几个决定:
 *
 *   - **VMA 只描述"哪些地址合法", 页表由 fault_in 按需补**。vspace_vma_add 一行都
 *     不碰页表 —— 这是它与 vspace_map_range 的本质区别。
 *   - **vspace_vma_remove 只动登记**: 不 unmap、不还页。这与 SYS_brk 缩小的既有语义
 *     一致 (缩小后的地址不保证能重新分配, 见 vspace.h)。
 *   - **fault_in 刻意不 memset**: pmm_alloc_page() 自己保证清零 (pmm.c 的
 *     zero_phys_range), "读未写的匿名内存得到 0" 这条由那份契约提供。这里再零填一次
 *     既是浪费, 又会把"pmm 不再清零"这种回归掩盖掉 —— 那正是信息泄漏的来源。
 *   - **fault_in 对"页已经映射"的处理**见函数内注释 (保护型故障绝不能返回 0,
 *     否则 iretq 会无限重试同一条指令 = 挂死)。
 * ================================================================================== */

static void vma_table_reset(struct vspace *vs)
{
    for (uint32_t i = 0; i < VSPACE_VMA_MAX; i++) {
        vs->vmas[i].start = 0;
        vs->vmas[i].end   = 0;
        vs->vmas[i].flags = 0;
        vs->vmas[i].kind  = 0;
        vs->vmas[i].used  = 0;
    }
    vs->nvmas = 0;
}

/* 找到包含 [page, page+1) 的那个 VMA (page 应该已下对齐)。没有返回 NULL。 */
static struct vma *vma_slot_for_page(struct vspace *vs, uint64_t page)
{
    for (uint32_t i = 0; i < VSPACE_VMA_MAX; i++) {
        struct vma *v = &vs->vmas[i];
        if (v->used != 0 && page >= v->start && page < v->end)
            return v;
    }
    return NULL;
}

/* 区间重叠判定: 相邻 (a_end == b_start) **不算**重叠。 */
static bool vma_overlaps(uint64_t a_start, uint64_t a_end, uint64_t b_start, uint64_t b_end)
{
    return !(a_end <= b_start || a_start >= b_end);
}

static bool vma_range_ok(uint64_t start, uint64_t end)
{
    if ((start & (VSPACE_PAGE_SIZE - 1ull)) != 0)
        return false;
    if ((end & (VSPACE_PAGE_SIZE - 1ull)) != 0)
        return false;
    if (start >= end)
        return false;
    if (start < VSPACE_MIN_ADDR)
        return false;
    /*
     * 整段必须落在 [VSPACE_MIN_ADDR, VSPACE_STACK_TOP] (与 vspace.h 的同一条要求一致):
     * 匿名区**不得长进栈区** —— `end` 可以恰好等于 VSPACE_STACK_TOP (栈区自己就是这样),
     * 但不能超过它。用栈顶当**硬上界**(而不是 VSPACE_USER_TOP)的理由: brk 向上长、
     * 栈向下长, 两者相向而行; 硬上界让"一次 brk 把自己顶进栈里"**不可能发生**,
     * 而不是事后被检测出来。
     */
    if (end > VSPACE_STACK_TOP)
        return false;
    return true;
}

int vspace_vma_add(struct vspace *vs, uint64_t start, uint64_t end,
                   uint64_t flags, uint32_t kind)
{
    if (vs == NULL || vs->pml4_phys == 0)
        return BANIX_EINVAL;
    if (!vma_range_ok(start, end))
        return BANIX_EINVAL;
    if ((flags & PTE_USER) == 0)                 /* 匿名用户区必须带 U 位 */
        return BANIX_EINVAL;
    if (kind != VMA_ANON && kind != VMA_STACK && kind != VMA_FILE)
        return BANIX_EINVAL;                     /* L1a-T1: VMA_FILE 也要被接受 */

    for (uint32_t i = 0; i < VSPACE_VMA_MAX; i++) {
        const struct vma *v = &vs->vmas[i];
        if (v->used != 0 && vma_overlaps(start, end, v->start, v->end))
            return BANIX_EEXIST;                 /* 重叠 (相邻允许) */
    }

    for (uint32_t i = 0; i < VSPACE_VMA_MAX; i++) {
        struct vma *v = &vs->vmas[i];
        if (v->used != 0)
            continue;
        v->start = start;
        v->end   = end;
        v->flags = flags;
        v->kind  = kind;
        v->used  = 1;
        vs->nvmas++;
        return BANIX_OK;
    }

    return BANIX_ENOMEM;                         /* 表满: 诚实失败, 不静默丢弃 */
}

int vspace_vma_remove(struct vspace *vs, uint64_t start, uint64_t end)
{
    if (vs == NULL || vs->pml4_phys == 0)
        return BANIX_EINVAL;
    if ((start & (VSPACE_PAGE_SIZE - 1ull)) != 0 || (end & (VSPACE_PAGE_SIZE - 1ull)) != 0)
        return BANIX_EINVAL;
    if (start >= end)
        return BANIX_EINVAL;

    for (uint32_t i = 0; i < VSPACE_VMA_MAX; i++) {
        struct vma *v = &vs->vmas[i];
        if (v->used == 0)
            continue;
        if (start < v->start || end > v->end)
            continue;                            /* 不在这个 VMA 里 */

        if (start == v->start && end == v->end) {
            /* 整段撤销 -> 槽位释放 */
            v->start = 0;
            v->end   = 0;
            v->flags = 0;
            v->kind  = 0;
            v->used  = 0;
            if (vs->nvmas > 0)
                vs->nvmas--;
            return BANIX_OK;
        }
        if (start == v->start) {                 /* 从左端缩 */
            v->start = end;
            return BANIX_OK;
        }
        if (end == v->end) {                     /* 从右端缩 */
            v->end = start;
            return BANIX_OK;
        }
        /*
         * 严格落在内部 = 需要把一个区间拆成两个。契约只允许"完全匹配或落在它的一端",
         * 所以这里明确拒绝 (而不是悄悄少登记)。
         */
        return BANIX_EINVAL;
    }

    return BANIX_EINVAL;
}

int vspace_is_vma(const struct vspace *vs, uint64_t va)
{
    if (vs == NULL)
        return 0;
    for (uint32_t i = 0; i < VSPACE_VMA_MAX; i++) {
        const struct vma *v = &vs->vmas[i];
        if (v->used != 0 && va >= v->start && va < v->end)
            return 1;
    }
    return 0;
}

void vspace_dump_vmas(const struct vspace *vs)
{
    if (vs == NULL) {
        kprintf("vspace: vmas (none)\n");
        return;
    }

    kprintf("vspace: %u vma(s) (pml4=0x%llx)\n",
            (unsigned)vs->nvmas, (unsigned long long)vs->pml4_phys);
    for (uint32_t i = 0; i < VSPACE_VMA_MAX; i++) {
        const struct vma *v = &vs->vmas[i];
        if (v->used == 0)
            continue;
        kprintf("vspace:   [%u] %s [0x%lx, 0x%lx) flags=0x%lx\n",
                (unsigned)i,
                (v->kind == VMA_STACK) ? "stack" : "anon",
                (unsigned long)v->start, (unsigned long)v->end,
                (unsigned long)v->flags);
    }
}

/* ------------------------------------------------------------------ clone 用遍历 */

/*
 * 遍历用户半区 [0, VSPACE_PML4_USER_ENTRIES) 的**4 KiB 叶子**, 对每个已映射叶子调 cb。
 * cb 返回非 0 立即中止并把该值返回给调用方。用户半区不该出现大页 (阶段 7 的建表路径
 * 永远产生 4 KiB 叶子), 遇到就警告并跳过 —— 与 vspace_destroy() 的处置一致。
 */
static int walk_user_leaves(uint64_t pml4_phys,
                            int (*cb)(void *ctx, uint64_t va, uint64_t pa, uint64_t flags),
                            void *ctx)
{
    uint64_t *pml4 = table_at(pml4_phys);

    for (uint64_t i4 = 0; i4 < VSPACE_PML4_USER_ENTRIES; i4++) {
        uint64_t e4 = pml4[i4];
        if ((e4 & PTE_PRESENT) == 0)
            continue;

        uint64_t *pdpt = table_at(pte_addr(e4));
        for (uint64_t i3 = 0; i3 < TABLE_ENTRIES; i3++) {
            uint64_t e3 = pdpt[i3];
            if ((e3 & PTE_PRESENT) == 0)
                continue;
            if (e3 & PTE_HUGE) {
                kprintf("vspace: warning: 1GiB huge leaf in user half; skipped\n");
                continue;
            }

            uint64_t *pd = table_at(pte_addr(e3));
            for (uint64_t i2 = 0; i2 < TABLE_ENTRIES; i2++) {
                uint64_t e2 = pd[i2];
                if ((e2 & PTE_PRESENT) == 0)
                    continue;
                if (e2 & PTE_HUGE) {
                    kprintf("vspace: warning: 2MiB huge leaf in user half; skipped\n");
                    continue;
                }

                uint64_t *pt = table_at(pte_addr(e2));
                for (uint64_t i1 = 0; i1 < TABLE_ENTRIES; i1++) {
                    uint64_t e1 = pt[i1];
                    if ((e1 & PTE_PRESENT) == 0)
                        continue;

                    uint64_t va = (i4 << 39) | (i3 << 30) | (i2 << 21) | (i1 << 12);
                    int rc = cb(ctx, va, pte_addr(e1), e1 & ~PTE_ADDR_MASK);
                    if (rc != BANIX_OK)
                        return rc;
                }
            }
        }
    }
    return BANIX_OK;
}

struct clone_ctx {
    struct vspace *dst;
};

/* 复制一个叶子: 新页 + 内容急拷贝 + 映射进 dst。 */
static int clone_leaf(void *ctxp, uint64_t va, uint64_t pa, uint64_t flags)
{
    struct clone_ctx *c = (struct clone_ctx *)ctxp;

    uint64_t newpa = pmm_alloc_page();           /* pmm 保证已清零 */
    if (newpa == 0)
        return BANIX_ENOMEM;

    /* 急拷贝 (不是 COW, 见 vspace.h 的说明): 父子从此完全隔离。 */
    memcpy(table_at(newpa), table_at(pa), VSPACE_PAGE_SIZE);

    int rc = paging_map_page(c->dst->pml4_phys, va, newpa, flags);
    if (rc != BANIX_OK) {
        pmm_free_page(newpa);                    /* 这一页还没进页表, 直接归还 */
        return rc;
    }
    return BANIX_OK;
}

/* 回滚: 把 dst 用户半区里已映射的叶子全部 unmap 并归还 PMM。 */
static int drop_leaf(void *ctxp, uint64_t va, uint64_t pa, uint64_t flags)
{
    struct vspace *dst = (struct vspace *)ctxp;

    (void)flags;
    /*
     * 顺序必须"先 unmap 再归还 PMM" —— 页表里还指着它的时候归还, 并发的 page walk
     * 就可能读到已经被别人复用的内存 (与 vspace_map_range 回滚同一个理由)。
     */
    paging_unmap_page(dst->pml4_phys, va);
    if (pa != 0)
        pmm_free_page(pa);
    return BANIX_OK;
}

/* ------------------------------------------------------------------ 按需补页 */

int vspace_fault_in(struct vspace *vs, uint64_t va, uint64_t err)
{
    if (vs == NULL || vs->pml4_phys == 0)
        return BANIX_ENOENT;                     /* 没有地址空间 = 这段内存不可用 */

    uint64_t page = va & ~(VSPACE_PAGE_SIZE - 1ull);   /* va 不必页对齐 */

    struct vma *v = vma_slot_for_page(vs, page);
    if (v == NULL) {
        /*
         * 【诊断探针 2026-10-06, 门控在 g_banix_verbose】
         *
         * 真机现象: gcc -c 的子进程 (cc1) 在 cr2 = 栈区底**外 0x80 字节**处 #PF,
         * 而故障点**跟着 VSPACE_STACK_MAX 走** (8 MiB -> cr2=0x7f7fdfa8,
         * 32 MiB -> cr2=0x7dffdf80) ⇒ 不是"栈太小", 是子进程一路走到界外。
         *
         * 这行把"故障地址 / VMA 表规模 / 附近(±128 KB)的 VMA 边界"一次打全,
         * 用来分清两种完全不同的病:
         *   A) 该页**本该**在某个 VMA 里 (VMA 范围算错 / 克隆丢了区间);
         *   B) 地址**确实**在所有 VMA 之外 (RSP 被写坏, 或函数的帧巨大)。
         * 只在没有 VMA 命中时才打 (故障路径, 不会刷屏), 且默认关闭。
         */
        extern int g_banix_verbose;

        if (g_banix_verbose) {
            kprintf("[pf-novma] cr2=0x%lx vmas=%u\n",
                    (unsigned long)va, (unsigned)vs->nvmas);

            for (uint32_t i = 0; i < vs->nvmas && i < VSPACE_VMA_MAX; i++) {
                const struct vma *w = &vs->vmas[i];

                if (page + 0x20000ull >= w->start && page <= w->end + 0x20000ull)
                    kprintf("           vma[%u] kind=%u [0x%lx, 0x%lx)\n",
                            (unsigned)i, (unsigned)w->kind,
                            (unsigned long)w->start, (unsigned long)w->end);
            }
        }

        return BANIX_ENOENT;                     /* 不属于任何 VMA -> SIGSEGV */
    }

    /*
     * #PF error_code: bit1 = 写操作。写只读区 -> **越权**。
     * B5: 这里与"不属于任何 VMA"用**不同的负错误码** (EACCES vs ENOENT):
     * 两者对用户都是 SIGSEGV, 但对诊断完全不是一回事, 本会话就有人把一次 err=0x7 的
     * 写保护故障误读成缺页。调用方语义不变 (pf.c 对任何负值都发 SIGSEGV)。
     */
    if ((err & 0x2u) != 0 && (v->flags & PTE_WRITE) == 0)
        return BANIX_EACCES;

    uint64_t pa = 0;
    uint64_t fl = 0;
    if (paging_query_page(vs->pml4_phys, page, &pa, &fl) == BANIX_OK) {
        /*
         * 这一页已经在页表里 (例如另一个线程刚刚补过、或者这本来就是一次保护型故障)。
         * **只有"缺页"型 (bit0 = P = 0) 才能返回 0** —— 返回 0 意味着调用方 iretq
         * 重试那条指令; 若故障其实是"写了只读页", 重试必然再次触发同一个 #PF,
         * 于是无限循环、整台机器挂死。保护型故障一律按越权拒掉 (B5: EACCES)。
         */
        return ((err & 0x1u) == 0) ? BANIX_OK : BANIX_EACCES;
    }

    uint64_t newpa = pmm_alloc_page();
    if (newpa == 0)
        return BANIX_ENOMEM;

    /*
     * 刻意**不**在这里 memset: pmm_alloc_page() 已经保证新页清零 (pmm.c 里的
     * zero_phys_range), "读未写的匿名内存恒为 0" 由那份契约提供。这里再零填一次
     * 既浪费一个页写, 也会把"pmm 不再清零"这种回归掩盖掉 —— 而那正是信息泄漏。
     */
    int rc = vspace_map(vs, page, newpa, v->flags);
    if (rc != BANIX_OK) {
        pmm_free_page(newpa);
        /* vspace_map 的失败 (参数/表结构) 对用户就是"这段内存不可用"。 */
        return BANIX_ENOENT;
    }

    return BANIX_OK;
}

/* ------------------------------------------------------------------ 克隆 */

int vspace_clone_user(const struct vspace *src, struct vspace *dst)
{
    if (src == NULL || dst == NULL)
        return BANIX_EINVAL;
    if (src->pml4_phys == 0 || dst->pml4_phys == 0)
        return BANIX_EINVAL;
    if (src == dst)
        return BANIX_EINVAL;
    if (src->pml4_phys == dst->pml4_phys)
        return BANIX_EINVAL;                     /* 同一个地址空间: 不是克隆 */

    /* 内核高半区共享: 只复制表项, 代价 0 页。 */
    paging_clone_kernel_half(dst->pml4_phys, src->pml4_phys);

    /* 用户半区: 逐页急拷贝。未映射的页保持未映射 (VMA 里的空洞照旧按需)。 */
    struct clone_ctx c;
    c.dst = dst;

    int rc = walk_user_leaves(src->pml4_phys, clone_leaf, &c);
    if (rc != BANIX_OK) {
        /*
         * 回滚: dst 必须是 vspace_create_user() 刚建出来的 (契约), 所以它用户半区里
         * 的叶子**全部**是本次复制的 —— 一律撤掉并归还 PMM, 不留半张表。
         * (中间层页表页不回滚: 它们属于 dst, 由调用方的 vspace_destroy(dst) 收。)
         */
        (void)walk_user_leaves(dst->pml4_phys, drop_leaf, dst);
        kprintf("vspace: clone_user failed (%d); rolled back the copied pages\n", rc);
        return rc;
    }

    /* VMA 表整体复制 (父子区间一致)。 */
    for (uint32_t i = 0; i < VSPACE_VMA_MAX; i++)
        dst->vmas[i] = src->vmas[i];
    dst->nvmas = src->nvmas;

    return BANIX_OK;
}

/* ==========================================================================================
 * L1a-T1: 真 mmap / munmap / mprotect (急切映射)
 *
 * 设计取舍 (见 vspace.h 的契约):
 *   - **急切**而不是按需: 复用 vspace_map_range() —— 它一次把整段页从 PMM 拿来并清零,
 *     且**自带失败全回滚**。mmap 出来的区间是完整映射的, 因此不会走 fault_in (那是 brk/栈的)。
 *   - **保留 Banix 的 VMA 表**: 一个 mmap 一条 VMA 登记; 表满就是诚实的 BANIX_ENOMEM。
 *     (Banana_OS 没有 VMA 表, 所以这一层是 Banix 自己的设计, 不照抄。)
 *   - **mprotect 真改 PTE** (Banana_OS 的那个是桩) 并刷新 TLB。
 *   - 任何路径都不 panic, 全部返回负错误码。
 * ========================================================================================== */

/* Linux prot 位 (数值来自 task-71; 常量名由 T2 放进 include/banix/linux.h, 这里不依赖它)。 */
#define LINUX_PROT_WRITE  0x2ull
#define LINUX_PROT_EXEC   0x4ull

/* Linux map_flags 位。 */
#define LINUX_MAP_FIXED     0x10ull
#define LINUX_MAP_ANONYMOUS 0x20ull

/* 非 FIXED 的扫描窗口起点: 定义在文件顶部 (C6 的编译期断言要用它), 这里不再重复定义。 */

static uint64_t va_page_up(uint64_t va)
{
    return (va + VSPACE_PAGE_SIZE - 1ull) & ~(VSPACE_PAGE_SIZE - 1ull);
}

/* Linux prot -> PTE_* (不含 PTE_PRESENT: paging_map_page 会加)。
   数据页**默认不可执行** (PTE_NX), 只有显式 EXEC 才清掉 NX。 */
uint64_t vspace_prot_to_pte(uint64_t prot)
{
    uint64_t flags = PTE_USER;                          /* READ 是基线 */

    if ((prot & LINUX_PROT_WRITE) != 0)
        flags |= PTE_WRITE;
    if ((prot & LINUX_PROT_EXEC) == 0)
        flags |= PTE_NX;                                /* 非可执行 -> NX */
    return flags;
}

/* 整段是否落在 mmap 允许的窗口内 (页对齐已由调用方保证)。 */
static bool mmap_range_allowed(uint64_t start, uint64_t end)
{
    if (start < VSPACE_MIN_ADDR)
        return false;
    if (end > VSPACE_STACK_TOP)                         /* [MIN, STACK_TOP): end 可等于上界 */
        return false;
    if (end <= start)
        return false;
    return true;
}

/* 这一段是否既没有 VMA 登记、也没有已映射的页 (FIXED 与扫描两条路径都用它)。 */
static bool mmap_range_free(struct vspace *vs,
                            uint64_t start, uint64_t end, bool *has_live)
{
    for (uint64_t va = start; va < end; va += VSPACE_PAGE_SIZE) {
        if (vspace_is_vma(vs, va) == 1)
            return false;
        uint64_t pa = 0, fl = 0;
        if (vspace_query(vs, va, &pa, &fl) == BANIX_OK) {
            if (has_live != NULL)
                *has_live = true;
            return false;
        }
    }
    return true;
}

/* 逐页撤销映射并把物理页**真的**还给 PMM; 未映射的页跳过 (POSIX: munmap 容忍空洞)。 */
static int unmap_free_range(struct vspace *vs, uint64_t start, uint64_t end)
{
    for (uint64_t va = start; va < end; va += VSPACE_PAGE_SIZE) {
        uint64_t pa = 0, fl = 0;
        if (vspace_query(vs, va, &pa, &fl) == BANIX_OK) {
            int rc = vspace_unmap(vs, va);
            if (rc != BANIX_OK)
                return rc;
            if (pa != 0)
                pmm_free_page(pa);
        }
    }
    return BANIX_OK;
}

/* 把 [start,end) 覆盖到的 VMA 登记**精确**裁掉 (只动登记; 页由调用方负责)。
 *
 * 旧实现在"只覆盖 VMA 的一部分"时**整条撤销** (注释里写着"已知简化")。后果是**同一族
 * 写穿问题的另一半**:
 *   - VMA 之外的页**还映射着**, 却不再属于任何 VMA ⇒ 之后任何一个 #PF 都会因为
 *     vma_slot_for_page() 返回 NULL 而走 `vspace_fault_in -> BANIX_ENOENT` ⇒ SIGSEGV。
 *     也就是"munmap 之后剩下的那一段本来还该可用, 却永久不可用";
 *   - 这些页对 mmap_find_free 依然算"被占用"(它按**页表**判), 所以地址空间也一并泄漏。
 * glibc 的 malloc_trim / mremap / 大块 free 都会做**部分** munmap, Python 那种
 * "大量 import + 反复分配释放"的负载迟早会踩到, 而且现场看起来像用户态堆坏了。
 *
 * 现在: 覆盖到的 VMA 被拆成**左残段** [s,start) 与**右残段** [end,e), 非空就分别重新
 * 登记 (flags/kind 原样保留, 所以 fault_in 的只读/可写判定不变)。
 * 表满 (VSPACE_VMA_MAX) 时无法保留残段: 打印一行并退化为旧的"整条撤销" ——
 * 响亮失败 > 静默错, 但绝不静默留下"没有 VMA 的活页"而不出声。 */
static void drop_vmas_in_range(struct vspace *vs, uint64_t start, uint64_t end)
{
    for (uint32_t i = 0; i < VSPACE_VMA_MAX; i++) {
        if (!vs->vmas[i].used)
            continue;
        const uint64_t s     = vs->vmas[i].start;
        const uint64_t e     = vs->vmas[i].end;
        const uint64_t flags = vs->vmas[i].flags;
        const uint32_t kind  = vs->vmas[i].kind;

        if (e <= start || s >= end)
            continue;                                   /* 不相交 */

        /* 左右残段 (区间都是页对齐的, start/end 由调用方保证对齐)。 */
        const uint64_t ls = s;
        const uint64_t le = (start < e) ? start : e;
        const uint64_t rs = (end > s) ? end : s;
        const uint64_t re = e;
        const bool     has_l = le > ls;
        const bool     has_r = re > rs;

        (void)vspace_vma_remove(vs, s, e);               /* 先整条摘掉, 再按残段重建 */

        if (has_l && vspace_vma_add(vs, ls, le, flags, kind) != BANIX_OK)
            kprintf("vspace: partial unmap lost the low VMA remainder "
                    "[0x%lx,0x%lx) (VMA table full?)\n",
                    (unsigned long)ls, (unsigned long)le);
        if (has_r && vspace_vma_add(vs, rs, re, flags, kind) != BANIX_OK)
            kprintf("vspace: partial unmap lost the high VMA remainder "
                    "[0x%lx,0x%lx) (VMA table full?)\n",
                    (unsigned long)rs, (unsigned long)re);
    }
}

/* ---- 诊断 (默认关) ---------------------------------------------------------------------
 * build.ps1 把 $env:BANIX_DIAG 里的每个名字变成 -D<名字> (见 file.c 的同类用法)。
 * 用法: $env:BANIX_DIAG = 'VMAFILE_TRACE'; ... 带 trace 的构建永不作为验收表。
 * 定义在这里是因为 mmap_find_free 也要用它。 */
#ifdef VMAFILE_TRACE
#define VMA_TRACE(...) kprintf(__VA_ARGS__)
#else
#define VMA_TRACE(...) do { } while (0)
#endif

/* 宿主构建下每次"候选探测"回调一次 (给宿主断言"扫描代价"用; 内核构建里只在
   VMAFILE_TRACE 下打印计数)。 */
#ifdef VSPACE_HOST_TEST
extern void vspace_host_scan_probe(void);
#define VMA_SCAN_PROBE() vspace_host_scan_probe()
#else
#define VMA_SCAN_PROBE() do { } while (0)
#endif

/* 找一个足够大的空闲区间 (标准**首次适配**)。
 *
 * C3b (真机卡死修复): 旧实现"每个候选起点都重新逐页验证整个 npages 窗口" —— 请求 554 页
 * (2.26 MB 的 .so) 时, 起点被占之后每个候选都要重验 554 页, 在 ~43 万页的窗口里就是
 * **O(n²)**, 真机表现为**卡死**(不崩、不报错、连 `[vma] fill` 都没打出来)。
 * 现在两步:
 *   (1) **VMA 表跳跃**: 候选区间与任何已登记 VMA 相交时, 直接跳到"所有相交 VMA 末尾的最大值"
 *       (最多 VSPACE_VMA_MAX=32 次) ⇒ O(n) 且 n=32;
 *   (2) **页表验证只对被选中的那一段** (mmap_range_free) —— 它才是正确性来源 (VMA 表可能
 *       落后于页表, 例如别处手动 map 过)。被选中段不通才前进一页重试 (罕见)。
 * `from` 仍只当**起点**: 非法/过低就用窗口起点; 提示指向已占区间时不会越界或重叠。 */
static bool mmap_find_free(struct vspace *vs, uint64_t npages, uint64_t from, uint64_t *out)
{
    uint64_t step = VSPACE_PAGE_SIZE;
    uint64_t span = npages * step;
    if (span < npages)                                   /* 乘法溢出 */
        return false;
    if (from < VSPACE_MMAP_SCAN_BASE || (from & (step - 1ull)) != 0)
        from = VSPACE_MMAP_SCAN_BASE;                    /* 非法/过低的提示 -> 窗口起点 */

    uint64_t va = from;
    uint64_t probes = 0;

    for (;;) {
        if (va + span < va)                              /* 加法溢出 */
            break;
        if (va + span > VSPACE_STACK_TOP)
            break;

        uint64_t jump = 0;
        for (uint32_t i = 0; i < VSPACE_VMA_MAX; i++) {
            if (!vs->vmas[i].used)
                continue;
            uint64_t s = vs->vmas[i].start;
            uint64_t e = vs->vmas[i].end;
            if (e <= va || s >= va + span)
                continue;                                /* 不相交 */
            if (e > jump)
                jump = e;                                /* 取最远的末尾 */
        }
        if (jump != 0) {
            probes++;
            VMA_SCAN_PROBE();
            va = (jump + step - 1ull) & ~(step - 1ull);   /* 跳到该 VMA 之后, 不是 +1 页 */
            continue;
        }

        probes++;
        VMA_SCAN_PROBE();
        if (mmap_range_free(vs, va, va + span, NULL)) {
            VMA_TRACE("[vma] find npages=%lu from=0x%lx -> 0x%lx probes=%lu\n",
                      (unsigned long)npages, (unsigned long)from,
                      (unsigned long)va, (unsigned long)probes);
            *out = va;
            return true;
        }
        va += step;                                      /* 罕见: 页表有 VMA 表没记的映射 */
    }

    VMA_TRACE("[vma] find npages=%lu from=0x%lx FAILED probes=%lu\n",
              (unsigned long)npages, (unsigned long)from, (unsigned long)probes);
    return false;
}

/* 刷新 TLB。
 * C4 (L1a): 单页 PTE 改动**优先用 invlpg**(见 tlb_invlpg_page), 整 CR3 重载只作兜底 ——
 * 仓库里没有可复用的 invlpg 助手 (paging.c 的 tlb_sync_if_current 是 static), 所以这里
 * 自己写一条, 但**只写一条、写清楚、宿主构建里换成计数器**(invlpg 是特权指令, 宿主执行会崩)。
 * 只有当前地址空间才需要刷 (换过去时 CR3 天然全刷)。 */
#ifdef VSPACE_HOST_TEST
/* 宿主测试: 由 harness 提供, 记录"应该刷哪一页"(供断言页数与地址)。 */
extern void vspace_host_tlb_flush(uint64_t va);
static void tlb_invlpg_page(uint64_t va) { vspace_host_tlb_flush(va); }
#else
static void tlb_invlpg_page(uint64_t va)
{
    __asm__ __volatile__("invlpg (%0)" :: "r"((void *)(uintptr_t)va) : "memory");
}
#endif

static void mmap_flush_tlb(struct vspace *vs)
{
    if (vs == NULL)
        return;
    if (vspace_current_pml4() != vs->pml4_phys)
        return;             /* 不是当前地址空间: 无需刷新 (将来切过去时 CR3 会全刷) */
    write_cr3(read_cr3());  /* 兜底: 全量刷新 */
}

/* (VMA_TRACE / VMA_SCAN_PROBE 的宏定义已上移到 mmap_find_free 之前) */


/* VMA_FILE: 把文件内容灌进刚映射的页。
 *
 * `pa_buf` 是**建映射的那段代码**记下来的每页 PA (map_range_impl 的 pa_out):
 * 刚建好的页由建它的代码直接交出地址, 不再走 paging_query_page 二次 walk ——
 * line B 现场里那一步查不到刚映射的页, 结果把真实错误码折叠成了 mmap 的 -EINVAL。
 * 若调用方没给 pa_buf (本文件唯一调用方总会给), 才退回 vspace_query 并**原样传播**它的码。
 *
 * ⚠️ 必须**逐页**灌, 不能按"已读字节数 done"去算下一个 VA (短读之后它非页对齐)。
 */
static int mmap_fill_from_fd(struct vspace *vs, uint64_t start, uint64_t npages,
                             int fd, uint64_t off,
                             const uint64_t *pa_buf)
{
    VMA_TRACE("[vma] fill va=0x%lx len=0x%lx off=0x%lx fd=%d pml4=0x%lx\n",
              (unsigned long)start, (unsigned long)(npages * VSPACE_PAGE_SIZE),
              (unsigned long)off, fd,
              (unsigned long)(vs != NULL ? vs->pml4_phys : 0));

    long seek_rc = vfs_lseek(fd, (long)off, 0 /* SEEK_SET */);
    if (seek_rc < 0)
        return (int)seek_rc;                /* 如实传播 */

    for (uint64_t i = 0; i < npages; i++) {
        uint64_t va = start + i * VSPACE_PAGE_SIZE;
        uint64_t pa;

        if (pa_buf != NULL) {
            /* ★ P0-1 的正常路径: 用**建映射的那段代码**记下的 PA, 不做二次 walk。
               记录数组说这一页是 0 => 内部不一致 (调用方给了数组却没记全): 如实失败,
               绝不悄悄退回查表 —— 那会把"记录漏了"这个 bug 藏起来。 */
            pa = pa_buf[i];
            if (pa == 0) {
                VMA_TRACE("[vma] pa_buf[%lu] == 0 (recording incomplete)\n", (unsigned long)i);
                return BANIX_EINVAL;
            }
        } else {
            /* 退路 (本文件唯一调用方总会给数组): 只能查表, 并**原样传播**真实码。
               ★ 一个"把 -ENOENT 说成 -EINVAL"的折叠会把诊断价值全部抹掉。 */
            uint64_t qpa = 0, qfl = 0;
            int qrc = vspace_query(vs, va, &qpa, &qfl);
            VMA_TRACE("[vma] q va=0x%lx rc=%ld\n", (unsigned long)va, (long)qrc);
            if (qrc != BANIX_OK)
                return qrc;                 /* ★ P0-1: 原样传播, 不再 return BANIX_EINVAL */
            if (qpa == 0)
                return BANIX_EINVAL;
            pa = qpa;
        }

        void *kva = (void *)(uintptr_t)paging_phys_to_virt(pa);
        long n = vfs_read(fd, kva, VSPACE_PAGE_SIZE);
        if (n < 0)
            return (int)n;                  /* 如实传播 */
#ifdef VMAFILE_TRACE
        {
            /* 抽样打印"我实际放进这一页的头 16 字节" —— 与"同偏移的 vfs_read"对照,
               就能区分 (a) off 未 align_down / (b) len 把 p_filesz 之后也算进来 /
               (c) 源页与目标页的页内偏移没对齐 这三种形态。 */
            const uint8_t *b = (const uint8_t *)kva;
            kprintf("[vma] fill pg=%lu n=%ld head=%02x %02x %02x %02x %02x %02x %02x %02x "
                    "%02x %02x %02x %02x %02x %02x %02x %02x\n",
                    (unsigned long)i, n,
                    (unsigned)b[0], (unsigned)b[1], (unsigned)b[2], (unsigned)b[3],
                    (unsigned)b[4], (unsigned)b[5], (unsigned)b[6], (unsigned)b[7],
                    (unsigned)b[8], (unsigned)b[9], (unsigned)b[10], (unsigned)b[11],
                    (unsigned)b[12], (unsigned)b[13], (unsigned)b[14], (unsigned)b[15]);
        }
#endif
        if (n == 0)
            break;                          /* 文件读完: 其余页保持 pmm 清零的 0 */
    }
    return BANIX_OK;
}

int vspace_mmap(struct vspace *vs, uint64_t va_hint, size_t len,
                uint64_t prot, uint64_t map_flags, int fd, uint64_t off,
                uint64_t *va_out)
{
    if (vs == NULL || va_out == NULL || len == 0)
        return BANIX_EINVAL;

    uint64_t end_hint = (uint64_t)len + VSPACE_PAGE_SIZE - 1ull;
    if (end_hint < (uint64_t)len)                        /* size_t 溢出 */
        return BANIX_EINVAL;
    uint64_t npages = end_hint / VSPACE_PAGE_SIZE;
    uint64_t span = npages * VSPACE_PAGE_SIZE;
    if (span < npages)                                   /* 乘法溢出 */
        return BANIX_EINVAL;

    uint64_t pte = vspace_prot_to_pte(prot);
    uint64_t start;

    if ((map_flags & LINUX_MAP_FIXED) != 0) {
        if ((va_hint & (VSPACE_PAGE_SIZE - 1ull)) != 0)
            return BANIX_EINVAL;                         /* FIXED 必须页对齐 */
        start = va_hint;
        if (!mmap_range_allowed(start, start + span))
            return BANIX_EINVAL;
        /* POSIX 替换语义: 覆盖到的活映射**先 munmap** (页真归还, 不泄漏)。
           注意: 必须**逐页查"有没有活映射"**, 不能只看"这一段有没有 VMA" —— 有 VMA 的
           区间当然要先撤, 但判定必须独立 (否则 VMA 命中时会跳过 munmap, 随后 map 撞上
           已存在的 PTE 而失败)。 */
        bool has_live = false;
        for (uint64_t p = start; p < start + span; p += VSPACE_PAGE_SIZE) {
            uint64_t tpa = 0, tfl = 0;
            if (vspace_query(vs, p, &tpa, &tfl) == BANIX_OK) {
                has_live = true;
                break;
            }
        }
        if (has_live) {
            int rc = unmap_free_range(vs, start, start + span);
            if (rc != BANIX_OK)
                return rc;
        }
        drop_vmas_in_range(vs, start, start + span);
    } else {
        /* C3: va_hint 只当**起点**。先从提示处找; 找不到 (提示无效/那块已被占) 就退回
           窗口起点重扫 —— 提示绝不决定"能不能映", 更不决定"映到哪不检查"。 */
        if (!mmap_find_free(vs, npages, va_hint, &start)) {
            if (!mmap_find_free(vs, npages, VSPACE_MMAP_SCAN_BASE, &start))
                return BANIX_ENOMEM;                     /* 两条路都没有空闲区间 */
        }
    }

    uint64_t end = start + span;

    /* 文件映射 (非匿名 + fd >= 0) 需要把本次每页的 PA 记下来交给灌入逻辑 (P0-1),
       所以数组必须在**动地址空间之前**分配好: 分配失败就直接返回, 状态零变化。 */
    bool is_file = ((map_flags & LINUX_MAP_ANONYMOUS) == 0 && fd >= 0);
    uint64_t *pa_buf = NULL;
    if (is_file) {
        pa_buf = (uint64_t *)kmalloc((size_t)(npages * sizeof(uint64_t)));
        if (pa_buf == NULL)
            return BANIX_ENOMEM;
        for (uint64_t i = 0; i < npages; i++)
            pa_buf[i] = 0;
    }

    /* 取页 + 清零 + (文件映射时) 记录 PA; 全部由 map_range_impl 完成, 自带失败全回滚。 */
    int rc = map_range_impl(vs, start, (size_t)span, pte, pa_buf, npages);
    if (rc != BANIX_OK) {
        if (pa_buf != NULL)
            kfree(pa_buf);
        return rc;
    }

    /* 非匿名: 灌文件内容 (失败要把刚拿的页全部还回去)。 */
    int kind = VMA_ANON;
    if (is_file) {
        rc = mmap_fill_from_fd(vs, start, npages, fd, off, pa_buf);
        kfree(pa_buf);
        if (rc != BANIX_OK) {
            (void)unmap_free_range(vs, start, end);
            return rc;                                   /* 如实传播 (可能是 ENOENT/EFAULT/…) */
        }
        kind = (int)VMA_FILE;
    }

    /* 登记 VMA; 表满 -> ENOMEM, 同样全回滚 (一个字节都不留)。 */
    rc = vspace_vma_add(vs, start, end, pte, (uint32_t)kind);
    if (rc != BANIX_OK) {
        (void)unmap_free_range(vs, start, end);
        return rc;
    }

    *va_out = start;
    return BANIX_OK;
}

int vspace_munmap(struct vspace *vs, uint64_t va, size_t len)
{
    if (vs == NULL || len == 0)
        return BANIX_EINVAL;
    if ((va & (VSPACE_PAGE_SIZE - 1ull)) != 0)
        return BANIX_EINVAL;

    uint64_t end = va + (uint64_t)len;
    if (end < va)
        return BANIX_EINVAL;
    end = va_page_up(end);
    if (!mmap_range_allowed(va, end))
        return BANIX_EINVAL;

    int rc = unmap_free_range(vs, va, end);
    if (rc != BANIX_OK)
        return rc;
    drop_vmas_in_range(vs, va, end);
    return BANIX_OK;
}

int vspace_mprotect(struct vspace *vs, uint64_t va, size_t len, uint64_t prot)
{
    if (vs == NULL || len == 0)
        return BANIX_EINVAL;
    if ((va & (VSPACE_PAGE_SIZE - 1ull)) != 0)
        return BANIX_EINVAL;

    uint64_t end = va + (uint64_t)len;
    if (end < va)
        return BANIX_EINVAL;
    end = va_page_up(end);
    if (!mmap_range_allowed(va, end))
        return BANIX_EINVAL;

    uint64_t want = vspace_prot_to_pte(prot);

    /* 两段式: 先全部检查 (有未映射页就整段拒绝, 不做部分修改), 再改 PTE。 */
    for (uint64_t p = va; p < end; p += VSPACE_PAGE_SIZE) {
        uint64_t pa = 0, fl = 0;
        if (vspace_query(vs, p, &pa, &fl) != BANIX_OK)
            return BANIX_ENOMEM;                         /* 区间内有未映射页 */
    }
    for (uint64_t p = va; p < end; p += VSPACE_PAGE_SIZE) {
        uint64_t pa = 0, fl = 0;
        if (vspace_query(vs, p, &pa, &fl) != BANIX_OK)
            return BANIX_ENOMEM;                         /* 上面查过了, 防御性 */
        /* 真改 PTE: 保留地址位与其余属性, 只重设 WRITE/NX。 */
        uint64_t nf = (fl & ~(PTE_WRITE | PTE_NX)) | (want & (PTE_WRITE | PTE_NX));
        int rc = vspace_map(vs, p, pa & PTE_ADDR_MASK, nf);
        if (rc != BANIX_OK)
            return rc;
    }

    /* VMA 登记里的 flags 也要跟着改, 否则 fault_in 的只读/可写判定会和页表不一致。 */
    for (uint32_t i = 0; i < VSPACE_VMA_MAX; i++) {
        if (!vs->vmas[i].used)
            continue;
        if (vs->vmas[i].start >= va && vs->vmas[i].end <= end)
            vs->vmas[i].flags = want;
    }

    /*
     * C4: 逐页失效 —— 只改了这几页的 PTE, 所以只刷这几页 (整 CR3 重载会把整个地址空间
     * 的 TLB 都丢掉, 对 ld.so 那种"改一大片再立刻跑"的模式是性能灾难)。
     * 兜底: 页数很多时逐页 invlpg 反而比一次 CR3 重载贵, 那就整刷。
     */
    if (vspace_current_pml4() == vs->pml4_phys) {
        uint64_t nchanged = (end - va) / VSPACE_PAGE_SIZE;
        if (nchanged > 64u) {
            mmap_flush_tlb(vs);
        } else {
            for (uint64_t p = va; p < end; p += VSPACE_PAGE_SIZE)
                tlb_invlpg_page(p);
        }
    }

    return BANIX_OK;
}

/* ==========================================================================================
 * L1a-T1 线 B: 用**真文件**验证 VMA_FILE 路径
 *
 * 契约 (签名冻结, 线 A 的 selftest.c 按此调用):
 *   int vspace_selftest_file_map(void);     返回 0 = 全过; 负 = 失败; 内部打印 [vmafile] 行
 *
 * 六条判据全部要过才算 ok=1: open / 内容逐页 / 短读补零 / munmap / free_pages 回基线 / 无 panic。
 * **任何一条不过都返回负值并打印是哪一条** —— 绝不允许"跳过测试"当成过 (跳过 = 假绿)。
 *
 * 这里用**真内核 API** (vfs_open / vfs_lseek / vfs_read / pmm_stats), 没有替身。
 * 前置声明写在本文件里而不是头文件: 头文件属于线 A/T2 的接口面, 本文件不动它, 同时也满足
 * -Wmissing-prototypes。
 * ========================================================================================== */
int vspace_selftest_file_map(void);

#define VMAFILE_MOTD   "/etc/motd"
static const char vmafile_expect[] = "Banix phase 5 rootfs\n";   /* mkinitramfs.py:48 */

/* S2-12: 跨页真文件的抽样页数 (32 KiB)。别再大: 每抽一页要 4 KiB 内核缓冲。 */
#define VMAFILE_BIG_PAGES 8u

int vspace_selftest_file_map(void)
{
    int ok_open = 0, ok_read = 0, ok_zero = 0, ok_munmap = 0, ok_free = 0;
    int fd = -1;
    int rc;

    /* 1) 用真 VFS 打开 initramfs 里的 /etc/motd */
    rc = vfs_open(VMAFILE_MOTD, BANIX_O_RDONLY, 0u, &fd);
    if (rc == BANIX_OK && fd >= 0)
        ok_open = 1;
    else
        kprintf("[vmafile] FAIL: vfs_open(%s) rc=%d fd=%d\n", VMAFILE_MOTD, rc, fd);

    struct vspace *vs = vspace_create_user();
    if (vs == NULL) {
        kprintf("[vmafile] FAIL: vspace_create_user\n");
        if (fd >= 0)
            (void)vfs_close(fd);
        kprintf("[vmafile] open=%d read=0 free=0\n", ok_open);
        kprintf("[vmafile] ok=0\n");
        return BANIX_ENOMEM;
    }

    /* 预热页表: 页表页也要吃 PMM, 不预热就量绝对值会假红 (本阶段既有教训)。 */
    uint64_t warm = 0;
    if (vspace_mmap(vs, 0, VSPACE_PAGE_SIZE, 1u /*READ*/, 0x22u /*PRIVATE|ANON*/,
                    -1, 0, &warm) == BANIX_OK)
        (void)vspace_munmap(vs, warm, VSPACE_PAGE_SIZE);

    struct pmm_stats st0, st1;
    pmm_stats(&st0);

    uint64_t va = 0;
    if (ok_open) {
        /* 2) 走 VMA_FILE 路径: 非匿名 + fd >= 0 + PROT_READ + MAP_PRIVATE。 */
        rc = vspace_mmap(vs, 0, VSPACE_PAGE_SIZE, 1u /*READ*/, 0x02u /*PRIVATE*/,
                         fd, 0, &va);
        if (rc != BANIX_OK) {
            kprintf("[vmafile] FAIL: vspace_mmap(VMA_FILE) rc=%d\n", rc);
        } else {
            /* 3) 逐页比对内容 + 短读尾部补零 (motd 只有 21 字节, 所以尾部必须是 0)。 */
            uint64_t pa = 0, fl = 0;
            if (vspace_query(vs, va, &pa, &fl) != BANIX_OK) {
                kprintf("[vmafile] FAIL: query after mmap\n");
            } else {
                const uint8_t *p = (const uint8_t *)(uintptr_t)paging_phys_to_virt(pa);
                uint32_t n = (uint32_t)(sizeof(vmafile_expect) - 1u);
                int same = 1;
                for (uint32_t i = 0; i < n; i++) {
                    if (p[i] != (uint8_t)vmafile_expect[i]) {
                        same = 0;
                        kprintf("[vmafile] FAIL: byte %u = 0x%02x want 0x%02x\n",
                                i, (unsigned)p[i], (unsigned)(uint8_t)vmafile_expect[i]);
                        break;
                    }
                }
                ok_read = same;
                if (!same)
                    kprintf("[vmafile] FAIL: content mismatch (page 0)\n");
                int zero_ok = 1;
                for (uint32_t i = n; i < (uint32_t)VSPACE_PAGE_SIZE; i++) {
                    if (p[i] != 0) {
                        zero_ok = 0;
                        kprintf("[vmafile] FAIL: short-read tail not zero at offset %u (0x%02x)\n",
                                i, (unsigned)p[i]);
                        break;
                    }
                }
                ok_zero = zero_ok;
            }
            /* 4) munmap 真归还 */
            ok_munmap = (vspace_munmap(vs, va, VSPACE_PAGE_SIZE) == BANIX_OK);
            if (!ok_munmap)
                kprintf("[vmafile] FAIL: vspace_munmap\n");
        }
    }

    /*
     * S2-12: **跨页真文件**。上面的 /etc/motd 只有 21 字节, 永远只碰第 0 页 —— 它证明不了
     * "VMA_FILE 的跨页映射与逐页灌入" (页 i 是否真的对应文件偏移 i*4096)。这里再映射一个
     * 大真文件的**前 VMAFILE_BIG_PAGES 页**, 并按下面的**抽样策略**逐字节验证:
     *   - 抽样 4 页: 第 0 页、窗口最后一页、以及 1/3、2/3 处的中间页 (首/尾/中三种位置);
     *   - 每抽一页都与"**同一偏移**的 vfs_read 结果"比 4096 字节 ⇒ 页↔文件偏移的对应关系
     *     是被真验证的, 不是假设的;
     *   - **不**把整个文件读进内核缓冲 (那可能是 2 MB): 只抽 4 页 × 4 KiB。
     *   - 一个候选都打不开 => 这一项**失败** (绝不"跳过当通过")。
     */
    int ok_big = 0;
    uint64_t big_pages = 0;
    const char *big_path = NULL;
    static const char *const big_candidates[] = {
        "/lib64/ld-linux-x86-64.so.2",          /* 240,936 B */
        "/lib/x86_64-linux-gnu/libc.so.6",      /* 2,216,304 B */
    };
    if (ok_open) {
        int bfd = -1;
        for (unsigned ci = 0; ci < (unsigned)(sizeof(big_candidates) / sizeof(big_candidates[0])); ci++) {
            int orc = vfs_open(big_candidates[ci], BANIX_O_RDONLY, 0u, &bfd);
            if (orc == BANIX_OK && bfd >= 0) {
                big_path = big_candidates[ci];
                break;
            }
        }
        if (big_path == NULL) {
            kprintf("[vmafile] FAIL: no large file to map (tried %s)\n", big_candidates[0]);
        } else {
            uint64_t bva = 0;
            int brc = vspace_mmap(vs, 0, (size_t)VMAFILE_BIG_PAGES * VSPACE_PAGE_SIZE,
                                  1u /*READ*/, 0x02u /*PRIVATE*/, bfd, 0, &bva);
            if (brc != BANIX_OK) {
                kprintf("[vmafile] FAIL: big mmap(%s) rc=%d\n", big_path, brc);
            } else {
                uint8_t kbuf[4096];              /* 4 KiB 内核栈缓冲: 只为一页抽样 */
                const uint32_t np = (uint32_t)VMAFILE_BIG_PAGES;
                const uint32_t samples[4] = { 0u, np - 1u, np / 3u, (np * 2u) / 3u };
                int big_ok = 1;

                for (unsigned si = 0; si < 4u; si++) {
                    uint32_t pg = samples[si];
                    uint64_t sva = bva + (uint64_t)pg * VSPACE_PAGE_SIZE;
                    uint64_t spa = 0, sfl = 0;

                    int qrc = vspace_query(vs, sva, &spa, &sfl);
                    VMA_TRACE("[vma] big q pg=%u va=0x%lx rc=%ld\n",
                              (unsigned)pg, (unsigned long)sva, (long)qrc);
                    if (qrc != BANIX_OK) {
                        kprintf("[vmafile] FAIL: big query pg=%u rc=%d\n", (unsigned)pg, qrc);
                        big_ok = 0;
                        break;
                    }

                    long src = vfs_lseek(bfd, (long)((uint64_t)pg * VSPACE_PAGE_SIZE), 0);
                    if (src < 0) {
                        kprintf("[vmafile] FAIL: big seek pg=%u rc=%ld\n", (unsigned)pg, src);
                        big_ok = 0;
                        break;
                    }
                    long nr = vfs_read(bfd, kbuf, VSPACE_PAGE_SIZE);
                    if (nr != (long)VSPACE_PAGE_SIZE) {
                        kprintf("[vmafile] FAIL: big read pg=%u n=%ld (want %lu)\n",
                                (unsigned)pg, nr, (unsigned long)VSPACE_PAGE_SIZE);
                        big_ok = 0;
                        break;
                    }

                    const uint8_t *mp = (const uint8_t *)(uintptr_t)paging_phys_to_virt(spa);
                    for (uint32_t bi = 0; bi < (uint32_t)VSPACE_PAGE_SIZE; bi++) {
                        if (mp[bi] != kbuf[bi]) {
                            kprintf("[vmafile] FAIL: big content mismatch pg=%u off=%u (mapped=0x%02x read=0x%02x)\n",
                                    (unsigned)pg, (unsigned)bi,
                                    (unsigned)mp[bi], (unsigned)kbuf[bi]);
                            big_ok = 0;
                            break;
                        }
                    }
                    if (!big_ok)
                        break;
                }

                big_pages = np;
                if (vspace_munmap(vs, bva, (size_t)np * VSPACE_PAGE_SIZE) != BANIX_OK) {
                    kprintf("[vmafile] FAIL: big munmap\n");
                    big_ok = 0;
                }
                ok_big = big_ok;

                /* 大映射也必须精确归还 (与 motd 那条同一判据, 单独量一次)。 */
                struct pmm_stats stb;
                pmm_stats(&stb);
                if (stb.free_pages != st0.free_pages) {
                    kprintf("[vmafile] FAIL: big mapping did not return its pages (%lu -> %lu)\n",
                            (unsigned long)st0.free_pages, (unsigned long)stb.free_pages);
                    ok_big = 0;
                }
            }
            (void)vfs_close(bfd);
        }
    }

    /* 5) 页已归还 PMM: free_pages 回到预热后的基线 (精确相等, 不是"差不多") */
    pmm_stats(&st1);
    ok_free = (st1.free_pages == st0.free_pages);
    if (!ok_free)
        kprintf("[vmafile] FAIL: free_pages %llu -> %llu (want unchanged)\n",
                (unsigned long long)st0.free_pages, (unsigned long long)st1.free_pages);

    if (fd >= 0)
        (void)vfs_close(fd);
    vspace_destroy(vs);

    /* 6) 无 panic: panic 会让本函数永远返回不了, 所以只要走到这里就是 0 次;
       打印出来是为了让 [vmafile] 行自带这一条, 便于验收脚本逐项配对。 */
    int ok_all = (ok_open && ok_read && ok_zero && ok_munmap && ok_free && ok_big) ? 1 : 0;

    kprintf("[vmafile] open=%d read=%d free=%d\n", ok_open, ok_read, ok_free);
    kprintf("[vmafile] zero=%d munmap=%d big=%d panic=0\n", ok_zero, ok_munmap, ok_big);
    if (big_path != NULL)
        kprintf("[vmafile] big path=%s pages=%lu\n", big_path, (unsigned long)big_pages);
    kprintf("[vmafile] ok=%d\n", ok_all);

    /* 签名只要求"负 = 失败"; 仓库没有 BANIX_EIO, 用 EINVAL 表示自检失败。 */
    return ok_all ? BANIX_OK : BANIX_EINVAL;
}
