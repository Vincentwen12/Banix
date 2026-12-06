/*
 * Banix — .bex 格式层: 纯校验与规划 (x86_64, 阶段 6)
 *
 * 这一层**只读镜像、不碰地址空间、不分配任何内存**。任何畸形镜像都在这里被拒,
 * 所以"拒绝"天然是零副作用的 (loader.c 只有在规划完全通过之后才开始映射)。
 *
 * 校验规则逐条对应 task-25 的清单 (顺序也是刻意的: 先便宜且不可能越界的检查,
 * 再做区间/重叠/入口这种需要算术的检查, 全程用**减法**判越界以免 off+size 溢出)。
 *
 * 格式与语义的权威定义在 include/banix/bex.h —— 那是与用户态打包器共用的头。
 */

#include <kernel/bex.h>

#include <kernel/kprintf.h>
#include <kernel/vspace.h>      /* VSPACE_MIN_ADDR / VSPACE_USER_TOP / VSPACE_STACK_TOP */

#include <banix/error.h>

#include <stdbool.h>
#include <stdint.h>

_Static_assert(sizeof(struct bex_header) == BEX_HEADER_SIZE,
               "bex_header 必须是 136 字节 (字段顺序/类型不可改, 改了就抬版本号)");
_Static_assert(BEX_PAGE_SIZE == 4096u, "页大小必须是 4 KiB (与 paging.h 的 4 KiB 页一致)");
_Static_assert(BEX_DEFAULT_STACK_SIZE > 0 && BEX_MAX_STACK_SIZE >= BEX_DEFAULT_STACK_SIZE,
               "栈大小常量自相矛盾");

#define PAGE_MASK (BEX_PAGE_SIZE - 1ull)

/* 校验失败: 打印一条可定位的原因, 然后统一返回 -BANIX_ENOEXEC。
 * (与 elf.c 的 BAD() 同一风格: 加载失败在串口上必须能看出是哪一条不过。) */
#define BEX_BAD(...)                                    \
    do {                                                \
        kprintf("bex: reject: " __VA_ARGS__);           \
        return BANIX_ENOEXEC;                           \
    } while (0)

static uint64_t align_up(uint64_t v, uint64_t a)
{
    return (v + (a - 1ull)) & ~(a - 1ull);
}

/* [start, start+len) 必须 4 KiB 对齐起点、整体落在合法用户区间内。溢出安全。 */
static bool user_range_ok(uint64_t start, uint64_t len)
{
    if ((start & PAGE_MASK) != 0)
        return false;
    if (start < VSPACE_MIN_ADDR || start >= VSPACE_USER_TOP)
        return false;

    return len <= VSPACE_USER_TOP - start;
}

int bex_probe(const void *image, size_t size)
{
    if (image == NULL || size < 12u)
        return 0;

    const struct bex_header *h = (const struct bex_header *)image;

    return h->magic == BEX_MAGIC && h->version == BEX_VERSION && h->arch == BEX_ARCH_X86_64;
}

int bex_validate(const void *image, size_t size, struct bex_plan *out)
{
    if (image == NULL || out == NULL)
        return BANIX_EINVAL;

    /* 连头都放不下 -> 截断 (不允许"读到一个半截的头") */
    if (size < BEX_HEADER_SIZE)
        BEX_BAD("image too small for a header (%lu < %u bytes)\n",
                (unsigned long)size, (unsigned)BEX_HEADER_SIZE);

    const struct bex_header *h = (const struct bex_header *)image;

    /* ---- 1) 便宜的头部字段 ---- */
    if (h->magic != BEX_MAGIC)
        BEX_BAD("bad magic 0x%08x\n", (unsigned)h->magic);
    if (h->version != BEX_VERSION)
        BEX_BAD("unsupported version %u (want %u)\n", (unsigned)h->version,
                (unsigned)BEX_VERSION);
    if (h->arch != BEX_ARCH_X86_64)
        BEX_BAD("unsupported arch %u (want %u)\n", (unsigned)h->arch,
                (unsigned)BEX_ARCH_X86_64);

    /* PIE 是预留位: 阶段 6 不支持位置无关, 见到就拒。
     * 未知 flag 位同样拒绝: 与其按"将来才知道的语义"继续, 不如现在就明确失败。 */
    if ((h->flags & BEX_FLAG_PIE) != 0)
        BEX_BAD("PIE is not supported yet (flags=0x%x)\n", (unsigned)h->flags);
    if ((h->flags & ~(uint32_t)BEX_FLAG_KNOWN) != 0)
        BEX_BAD("unknown flag bits 0x%x\n", (unsigned)(h->flags & ~(uint32_t)BEX_FLAG_KNOWN));

    /* reserved 必须严格全 0: 这些槽位是留给"将来追加字段"的, 现在非 0 说明
     * 要么是伪造的镜像, 要么是比内核更新的打包器 —— 两种都不该按旧语义解释。 */
    for (unsigned i = 0; i < 6u; i++) {
        if (h->reserved[i] != 0)
            BEX_BAD("reserved[%u] = 0x%lx is not zero\n", i,
                    (unsigned long)h->reserved[i]);
    }

    /* ---- 2) 段内容必须整体落在镜像里 (减法判越界) ---- */
    if (h->code_off > (uint64_t)size || h->code_size > (uint64_t)size - h->code_off)
        BEX_BAD("code [off 0x%lx, +0x%lx) is outside the image (size %lu)\n",
                (unsigned long)h->code_off, (unsigned long)h->code_size,
                (unsigned long)size);
    if (h->data_off > (uint64_t)size || h->data_size > (uint64_t)size - h->data_off)
        BEX_BAD("data [off 0x%lx, +0x%lx) is outside the image (size %lu)\n",
                (unsigned long)h->data_off, (unsigned long)h->data_size,
                (unsigned long)size);

    /* ---- 3) bss 与 data 拼起来的 "内存映像" 不得溢出 ---- */
    if (h->bss_size > UINT64_MAX - h->data_size)
        BEX_BAD("data_size + bss_size overflows\n");

    uint64_t data_mem = h->data_size + h->bss_size;

    /* ---- 4) 两个 vaddr: 见下面的分别说明 ----
     *
     * code: **无条件**要求合法 (页对齐、用户半区)。code_size == 0 也拒 —— 没有代码段
     *       就没有"入口落在段内"可言 (第 6 条会明确报入口越界)。打包器永远会给出代码段,
     *       所以这里不存在"空得很正常"的情形。
     *
     * data: **只有内存映像非空 (data_size + bss_size > 0) 时才要求合法地址**。
     *       tools/bex_pack.py 的约定是: 没有数据段时写
     *       data_off=0 / data_size=0 / data_vaddr=0 / bss_size=0, 那是**正常且可表达**的
     *       情形, 必须放行 (data_vaddr=0 在这里不代表"忘了填", 而代表"没有这一段")。
     *       反过来, 只要 data_mem != 0, data_vaddr 就必须是合法页对齐用户地址 (0 一律拒):
     *       要往那里拷 data、零填 bss, 地址非法就没法装载。
     *
     * 为什么范围检查也要排除空段 (而不是"统一都查"): 本文件第 5 条**重叠检查**与
     * 第 8 条**brk 计算**都已经写了 `data_mem != 0` 这个前提 ("空段不参与")。
     * 范围检查漏了这一条, 结果是"同一文件内部约定不一致": 空数据段在别处被当作不存在,
     * 在这里却被当成非法区间 —— 阶段 6 里 9 个 .bex 有 7 个因此装不进来。
     * 下一个人若想"统一"回去, 请先看这条注释与 build\vfs-it / build\spawn-it 的回归。 */
    if (!user_range_ok(h->code_vaddr, h->code_size))
        BEX_BAD("code_vaddr 0x%lx (len 0x%lx) is not a page-aligned user range\n",
                (unsigned long)h->code_vaddr, (unsigned long)h->code_size);
    if (data_mem != 0 && !user_range_ok(h->data_vaddr, data_mem))
        BEX_BAD("data_vaddr 0x%lx (len 0x%lx) is not a page-aligned user range\n",
                (unsigned long)h->data_vaddr, (unsigned long)data_mem);

    /* user_range_ok 保证了 vaddr+len <= VSPACE_USER_TOP, 这里相加不会溢出 */
    uint64_t code_end = align_up(h->code_vaddr + h->code_size, BEX_PAGE_SIZE);
    uint64_t data_end = align_up(h->data_vaddr + data_mem, BEX_PAGE_SIZE);

    /* ---- 5) 两段不得重叠 (按页粒度; 空段不参与) ---- */
    if (h->code_size != 0 && data_mem != 0 &&
        h->code_vaddr < data_end && h->data_vaddr < code_end)
        BEX_BAD("code [0x%lx,+0x%lx) overlaps data [0x%lx,+0x%lx)\n",
                (unsigned long)h->code_vaddr, (unsigned long)h->code_size,
                (unsigned long)h->data_vaddr, (unsigned long)data_mem);

    /* ---- 6) 入口必须落在代码段内 (半开区间) ---- */
    if (h->code_size == 0 || h->entry < h->code_vaddr ||
        h->entry - h->code_vaddr >= h->code_size)
        BEX_BAD("entry 0x%lx is not inside [code_vaddr 0x%lx, +0x%lx)\n",
                (unsigned long)h->entry, (unsigned long)h->code_vaddr,
                (unsigned long)h->code_size);

    /* ---- 7) 栈: 0 -> 默认 64 KiB; 上限 1 MiB; 映射长度向上取整到页 ---- */
    uint64_t stack_size = (h->stack_size == 0) ? (uint64_t)BEX_DEFAULT_STACK_SIZE
                                               : h->stack_size;
    if (stack_size > (uint64_t)BEX_MAX_STACK_SIZE)
        BEX_BAD("stack_size 0x%lx exceeds the %u byte limit\n",
                (unsigned long)stack_size, (unsigned)BEX_MAX_STACK_SIZE);

    uint64_t stack_map = align_up(stack_size, BEX_PAGE_SIZE);

    if (stack_map == 0 || stack_map > VSPACE_STACK_TOP - VSPACE_MIN_ADDR)
        BEX_BAD("stack_size 0x%lx does not fit below VSPACE_STACK_TOP\n",
                (unsigned long)stack_size);

    uint64_t stack_base = VSPACE_STACK_TOP - stack_map;

    /* 栈不能和镜像区间打架: data_vaddr 可以合法地摆到栈下面, 那样一旦跑起来
     * 栈一压就冲掉数据段 —— 这种镜像必须拒。 */
    if ((h->code_size != 0 && h->code_vaddr < VSPACE_STACK_TOP && code_end > stack_base) ||
        (data_mem != 0 && h->data_vaddr < VSPACE_STACK_TOP && data_end > stack_base))
        BEX_BAD("image segments overlap the stack region [0x%lx, 0x%lx)\n",
                (unsigned long)stack_base, (unsigned long)VSPACE_STACK_TOP);

    /* ---- 8) program break: 各段末端对齐到 2 MiB (与 elf.c 同一约定) ---- */
    uint64_t brk_max = h->code_vaddr + h->code_size;

    if (data_mem != 0 && h->data_vaddr + data_mem > brk_max)
        brk_max = h->data_vaddr + data_mem;

    uint64_t brk = align_up(brk_max, BEX_BRK_ALIGN);

    if (brk > stack_base)
        BEX_BAD("brk 0x%lx would collide with the stack at 0x%lx\n",
                (unsigned long)brk, (unsigned long)stack_base);

    /* ---- 9) 全部通过: 填规划 ---- */
    out->entry = h->entry;

    out->code.vaddr     = h->code_vaddr;
    out->code.file_off  = h->code_off;
    out->code.file_size = h->code_size;
    out->code.mem_size  = h->code_size;                 /* 代码段没有 bss */
    out->code.map_size  = align_up(h->code_size, BEX_PAGE_SIZE);
    out->code.flags     = BEX_CODE_FLAGS;

    out->data.vaddr     = h->data_vaddr;
    out->data.file_off  = h->data_off;
    out->data.file_size = h->data_size;
    out->data.mem_size  = data_mem;                     /* data + bss, bss 显式零填 */
    out->data.map_size  = align_up(data_mem, BEX_PAGE_SIZE);
    out->data.flags     = BEX_DATA_FLAGS;

    out->stack_base     = stack_base;
    out->stack_map_size = stack_map;

    /*
     * 初始 %rsp = 栈区间**最上面那一页的起始地址** (不是区间上界!):
     * 上界 VSPACE_STACK_TOP 不在映射里, 拿它当 RSP 用户程序第一条 `mov (%rsp)`
     * 就 #PF (cr2 == 栈顶 && cs == 0x53, 阶段 4 实测过)。stack_map >= 4 KiB,
     * 所以它一定落在 [stack_base, VSPACE_STACK_TOP) 之内, 下面还有可生长的空间。
     * 这一页被清零 => 默认布局 argc=0 / argv={NULL} / envp={NULL} 是白送的。
     */
    out->stack_top = VSPACE_STACK_TOP - BEX_PAGE_SIZE;

    out->brk = brk;

    return BANIX_OK;
}
