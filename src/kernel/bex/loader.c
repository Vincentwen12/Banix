/*
 * Banix — .bex 加载执行层 (x86_64, 阶段 6)
 *
 * 只有这一层碰地址空间与 PMM。流程刻意分成三段, 每一段都"要么整段成, 要么整段
 * 回滚", 失败时只撤销**本次**映射的页 (先 unmap 再归还 PMM), 绝不销毁调用方的
 * vspace、也绝不动它原有的映射。
 *
 * 为什么不切 CR3 去写用户虚拟地址: 加载发生在**当前**上下文里, 而目标 vspace
 * 还没生效 (exec 是"先装好再切")。切过去再切回来的做法会在两条指令之间留下
 * "CR3 指向半装地址空间"的窗口, 一旦中途出错现场就全丢了。所以统一用
 * "vspace_query 拿物理地址 -> 经 HHDM 别名写" —— 与 elf.c 同一条路。
 */

#include <kernel/bex.h>

#include <kernel/kprintf.h>
#include <kernel/paging.h>
#include <kernel/pmm.h>
#include <kernel/vspace.h>

#include <banix/error.h>

#include <stddef.h>
#include <stdint.h>

/* 权限位必须与内核的 PTE_* 逐位一致 (两边一起改才能编过)。 */
_Static_assert(BEX_PTE_WRITE == PTE_WRITE, "BEX_PTE_WRITE 与 paging.h 不一致");
_Static_assert(BEX_PTE_USER == PTE_USER, "BEX_PTE_USER 与 paging.h 不一致");
_Static_assert(BEX_PTE_NX == PTE_NX, "BEX_PTE_NX 与 paging.h 不一致");

/* code 可执行且**不加 NX**; data 可写且 NX (段粒度 W^X); 栈与阶段 4 的 ELF 路径一致。 */
_Static_assert(BEX_CODE_FLAGS == PTE_USER, "code 段权限必须是 PTE_USER (可执行, 无 NX)");
_Static_assert(BEX_DATA_FLAGS == (PTE_USER | PTE_WRITE | PTE_NX),
               "data 段权限必须是 PTE_USER|PTE_WRITE|PTE_NX");
_Static_assert(BEX_STACK_FLAGS == (PTE_USER | PTE_WRITE),
               "栈权限必须与 init_proc.c 的 ELF 路径一致 (PTE_USER|PTE_WRITE)");

/*
 * 把已映射区域的字节填好:
 *   [0, file_size)          从 image[file_off + i] 拷贝
 *   [file_size, map_size)   显式写 0 (bss + 最后一个页的尾部填充)
 * vspace_map_range() 已经保证新页是清零的, 这里**仍然显式清零**: "bss 全 0"是
 * 格式契约, 不能只依赖分配器的实现细节 (哪天 PMM 改成不清零, 这里就会静默出错)。
 */
static int fill_region(struct vspace *vs, const struct bex_segment *seg,
                       const uint8_t *image)
{
    for (uint64_t off = 0; off < seg->map_size; off += BEX_PAGE_SIZE) {
        uint64_t pa = 0;
        uint64_t flags = 0;

        if (vspace_query(vs, seg->vaddr + off, &pa, &flags) != BANIX_OK || pa == 0) {
            kprintf("bex: page @0x%lx vanished right after mapping it\n",
                    (unsigned long)(seg->vaddr + off));
            return BANIX_EINVAL;
        }

        uint8_t *dst = (uint8_t *)(uintptr_t)paging_phys_to_virt(pa);

        for (uint64_t j = 0; j < BEX_PAGE_SIZE; j++) {
            uint64_t v = off + j;

            dst[j] = (v < seg->file_size) ? image[seg->file_off + v] : 0u;
        }
    }

    return BANIX_OK;
}

/*
 * 把一段已映射区域**显式**清零。
 *
 * 用在哪: 用户栈。PMM/vspace_map_range 已经保证新页是零 (pmm.h 的硬契约), 但栈
 * 顶那一页全 0 恰好就是 "argc=0 / argv={NULL} / envp={NULL}" 的默认布局 (见
 * banix/bex.h 的栈契约), 而且"用户栈上看不到任何内核残留数据"是安全属性 ——
 * 这种事不该只靠分配器的实现细节, 所以这里再走一遍显式清零。
 */
static int zero_region(struct vspace *vs, uint64_t vaddr, uint64_t map_size)
{
    for (uint64_t off = 0; off < map_size; off += BEX_PAGE_SIZE) {
        uint64_t pa = 0;
        uint64_t flags = 0;

        if (vspace_query(vs, vaddr + off, &pa, &flags) != BANIX_OK || pa == 0) {
            kprintf("bex: page @0x%lx vanished right after mapping it\n",
                    (unsigned long)(vaddr + off));
            return BANIX_EINVAL;
        }

        uint8_t *dst = (uint8_t *)(uintptr_t)paging_phys_to_virt(pa);

        for (uint64_t j = 0; j < BEX_PAGE_SIZE; j++)
            dst[j] = 0u;
    }

    return BANIX_OK;
}

/*
 * 撤销一段: 逐页 "查 -> unmap -> 归还 PMM"。
 * 顺序不能反: unmap 之后就查不到物理地址了 (vspace_map_range 自己的回滚也是
 * 这个顺序, 见 vspace.c)。只处理 map_size 覆盖的页 —— 也就是**本次**映射的那些。
 */
static void unmap_and_free(struct vspace *vs, uint64_t vaddr, uint64_t map_size)
{
    for (uint64_t off = 0; off < map_size; off += BEX_PAGE_SIZE) {
        uint64_t pa = 0;
        uint64_t flags = 0;

        if (vspace_query(vs, vaddr + off, &pa, &flags) != BANIX_OK)
            continue;                       /* 本来就没映射 */

        (void)vspace_unmap(vs, vaddr + off);

        if (pa != 0)
            pmm_free_page(pa);
    }
}

int bex_load(const void *image, size_t size, struct vspace *vs,
             uint64_t *entry_out, uint64_t *stack_top_out, uint64_t *brk_out)
{
    if (image == NULL || vs == NULL)
        return BANIX_EINVAL;

    /* 纯校验: 任何畸形镜像在这里就返回了, 地址空间一个字节都没动过。 */
    struct bex_plan plan;

    int rc = bex_validate(image, size, &plan);

    if (rc != BANIX_OK)
        return rc;

    const uint8_t *bytes = (const uint8_t *)image;
    unsigned mapped = 0;        /* 1 = code, 2 = +data, 3 = +stack (回滚进度) */

    /* ---- 段 1: code (可执行, 无 NX) ---- */
    if (plan.code.map_size != 0) {
        rc = vspace_map_range(vs, plan.code.vaddr, (size_t)plan.code.map_size,
                              plan.code.flags);
        if (rc != BANIX_OK) {
            kprintf("bex: mapping code [0x%lx,+0x%lx) failed (%d)\n",
                    (unsigned long)plan.code.vaddr, (unsigned long)plan.code.map_size, rc);
            goto fail;
        }
        mapped = 1;             /* 这一段的映射已经生效, 后面任何失败都要撤它 */

        rc = fill_region(vs, &plan.code, bytes);
        if (rc != BANIX_OK)
            goto fail;
    }

    /* ---- 段 2: data + bss (可写, NX) ---- */
    if (plan.data.map_size != 0) {
        rc = vspace_map_range(vs, plan.data.vaddr, (size_t)plan.data.map_size,
                              plan.data.flags);
        if (rc != BANIX_OK) {
            kprintf("bex: mapping data [0x%lx,+0x%lx) failed (%d)\n",
                    (unsigned long)plan.data.vaddr, (unsigned long)plan.data.map_size, rc);
            goto fail;
        }
        mapped = 2;

        rc = fill_region(vs, &plan.data, bytes);
        if (rc != BANIX_OK)
            goto fail;
    }

    /*
     * ---- 段 3: 用户栈 ----
     *
     * 阶段 7: **只立即映射初始 %rsp 所在的那一页**, 其余只登记 VMA_STACK, 页由首次
     * 访问的 #PF 补 (vspace_fault_in)。为什么必须映射那一页: 见 banix/bex.h 的栈契约
     * —— 初始 %rsp = VSPACE_STACK_TOP - 4096 必须落在**已映射**的区间里, 否则用户
     * 程序第一条 `mov (%rsp)` 立刻 #PF (cr2 == 栈顶 && cs == 0x53, 阶段 4 实测过)。
     *
     * plan.stack_map_size 现在是**VMA 覆盖的跨度** (栈向下能长到哪), 不再等于
     * "预映射长度" —— 预映射的只有 plan.stack_top 那一页。
     */
    rc = vspace_map_range(vs, plan.stack_top, BEX_PAGE_SIZE, BEX_STACK_FLAGS);
    if (rc != BANIX_OK) {
        kprintf("bex: mapping the initial stack page @0x%lx failed (%d)\n",
                (unsigned long)plan.stack_top, rc);
        goto fail;
    }
    mapped = 3;

    /* 整段栈区间登记成 VMA_STACK: 落在里面但没映射的页由缺页补。 */
    rc = vspace_vma_add(vs, plan.stack_base, plan.stack_base + plan.stack_map_size,
                        BEX_STACK_FLAGS, VMA_STACK);
    if (rc != BANIX_OK) {
        kprintf("bex: registering the stack VMA [0x%lx,+0x%lx) failed (%d)\n",
                (unsigned long)plan.stack_base, (unsigned long)plan.stack_map_size, rc);
        goto fail;
    }

    /* 显式清零那一页: 见 zero_region() 的注释 (默认布局 + 不泄露内核残留)。 */
    rc = zero_region(vs, plan.stack_top, BEX_PAGE_SIZE);
    if (rc != BANIX_OK)
        goto fail;

    /* ---- 成功 ---- */
    if (entry_out != NULL)
        *entry_out = plan.entry;
    if (stack_top_out != NULL)
        *stack_top_out = plan.stack_top;    /* = 初始 %rsp, 见 banix/bex.h 的栈契约 */
    if (brk_out != NULL)
        *brk_out = plan.brk;

#ifdef BANIX_QUIET_TRACE
/* 安静模式(交互会话): 静默每次装载的 "bex: loaded ..." 行。默认不变。 */
#define kprintf(...) ((void)0)
#endif
    kprintf("bex: loaded entry=0x%lx stack_top=0x%lx brk=0x%lx "
            "code=0x%lx+%lu data=0x%lx+%lu(bss %lu)\n",
            (unsigned long)plan.entry, (unsigned long)plan.stack_top,
            (unsigned long)plan.brk,
            (unsigned long)plan.code.vaddr, (unsigned long)plan.code.map_size,
            (unsigned long)plan.data.vaddr, (unsigned long)plan.data.map_size,
            (unsigned long)(plan.data.mem_size - plan.data.file_size));

    return BANIX_OK;

fail:
    /*
     * 回滚: 逆序, 且只撤**已经成功映射**的段 (vspace_map_range 自身是原子的,
     * 所以不存在"半段"的情况)。vs 本身与它原有的映射一概不动 —— 调用方仍拥有它,
     * 可以继续用, 也可以 vspace_destroy()。
     */
    if (mapped >= 3) {
        /*
         * 栈只映射了 plan.stack_top 那一页, 所以只撤那一页。
         * VMA 登记也要撤掉: 调用方失败后仍拥有 vs (可能重试), 留着登记会让重试的
         * vspace_vma_add 撞 EEXIST。撤登记不碰页表, 与上面那句是两件事。
         */
        unmap_and_free(vs, plan.stack_top, BEX_PAGE_SIZE);
        (void)vspace_vma_remove(vs, plan.stack_base, plan.stack_base + plan.stack_map_size);
    }
    if (mapped >= 2)
        unmap_and_free(vs, plan.data.vaddr, plan.data.map_size);
    if (mapped >= 1)
        unmap_and_free(vs, plan.code.vaddr, plan.code.map_size);

    kprintf("bex: load failed (%d); rolled back %u region(s)\n", rc, mapped);
    return rc;
}
