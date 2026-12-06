/*
 * Banix — 用户态内存访问 (uaccess, 阶段 4; 阶段 7 改走 fixup 背书的汇编拷贝)
 *
 * 这三个函数是"内核安全地碰用户内存"的**唯一**入口: 系统调用实现必须用它们,
 * 不许直接解引用用户给的指针。校验规则见 include/kernel/syscall_k.h:
 *   1. n == 0 -> 直接成功;
 *   2. 指针加法不回绕 (src + n >= src);
 *   3. 整段落在用户半区 [VSPACE_MIN_ADDR, VSPACE_USER_TOP), 低页 0 一律拒绝
 *      (用于抓住 NULL 解引用);
 *   4. 逐页在 sched_current()->vspace 里查得到, 且带 PTE_USER
 *      (copy_to_user 还要求 PTE_WRITE)。
 * 任一页不合规返回 -BANIX_EFAULT, 且**一个字节都不写** (先整段校验, 再做拷贝)。
 *
 * 【保护强度 · 阶段 7 更新 —— 这段话以前写错了, 现按实现改写】
 *   预校验照旧: 拷贝之前逐页确认"存在且带 U 位 (+ W 位)"。但**实际的搬运**已经
 *   不再是裸 memcpy, 而是 src/kernel/arch/x86_64/uaccess_copy.S 里的两条汇编:
 *   uaccess_copy_asm() / uaccess_copy_str_asm()。它们为**每一条可能故障的访存
 *   指令**在 .ex_table 里登记了恢复地址, 于是:
 *     - "校验通过之后、拷贝期间"页表发生变化 (另一个线程 unmap、按需补页、将来的
 *       COW)时, CPU 会以**内核态**触发 #PF;
 *     - pf.c 的 #PF 处理函数**先**查 extable_lookup(r->rip): 命中就把 r->rip 改到
 *       恢复地址、把返回寄存器置 -EFAULT, 内核毫发无损, 拷贝函数正常返回错误码;
 *     - 只有**没有** fixup 的内核态缺页才 panic —— 那才是真的内核 bug。
 *   **顺序是有语义的**: fixup 必须排在"内核态 panic"之前 (契约见 include/kernel/pf.h)。
 *   旧的说明写的是"解引用本身没有 fixup 表, 阶段 5 引入缺页处理时必须补真正的 fixup"
 *   —— 那句现在与实现矛盾, 已按上面整段替换: **注释与实现不一致本身就是缺陷**。
 */

#include <stddef.h>
#include <stdint.h>

#include <banix/error.h>

#include <kernel/paging.h>       /* PTE_USER / PTE_WRITE */
#include <kernel/sched.h>        /* sched_current() */
#include <kernel/syscall_k.h>
#include <kernel/vspace.h>       /* VSPACE_* / vspace_query */

#define UA_PAGE_SIZE 0x1000ull
#define UA_PAGE_MASK (~(UA_PAGE_SIZE - 1ull))

/* 页内偏移 (下对齐用它的补集); 抽出来是为了让"必须下对齐再查表"这条一眼可见 */
#define UA_PAGE_OFF(v) ((uint64_t)(v) & (UA_PAGE_SIZE - 1ull))

/*
 * ---------------------------------------------------------------------------
 * 汇编拷贝 (arch/x86_64/uaccess_copy.S, 接口在阶段 7 冻结)
 * ---------------------------------------------------------------------------
 *   uaccess_copy_asm(void *dst, const void *usrc, size_t n)
 *       0 / -BANIX_EFAULT;  n == 0 -> 0。**两个方向都用它**:
 *       copy_from_user 的故障在 load, copy_to_user 的故障在 store, 两边的访存
 *       指令都必须在 .ex_table 里登记。
 *   uaccess_copy_str_asm(char *dst, const char *usrc, size_t max)
 *       成功 -> **已拷字节数 (不含 NUL)**; 若 max 字节内没有 NUL -> 返回 max
 *       (调用方据此走"截断"分支); 失败 -> -BANIX_EFAULT。
 *       返回负数一律按 BANIX_EFAULT 处理。
 *   两者都**不做页表查询** —— 校验由本文件完成; 故障由 .ex_table + pf.c 兜住,
 *   这正是"预校验 + fixup"两层保护的分工。
 *   原型已冻结在 include/kernel/syscall_k.h (阶段 7), 本文件**不重复声明** ——
 *   同一个接口写两遍就是下一次"注释/声明与实现漂移"的种子。
 */

/*
 * 第 2、3 条: 指针加法不回绕 + 整段在用户半区。
 * 通过时把区间起点写进 *start_out。
 */
static int user_range_ok(const void *ptr, size_t n, uint64_t *start_out)
{
    uint64_t s = (uint64_t)(uintptr_t)ptr;
    uint64_t end;

    if (s + (uint64_t)n < s)                    /* 回绕 */
        return BANIX_EFAULT;

    end = s + (uint64_t)n;

    if (s < VSPACE_MIN_ADDR)                    /* 含 NULL 与低页 0 */
        return BANIX_EFAULT;
    if (end > VSPACE_USER_TOP)                  /* 越过用户半区上界 */
        return BANIX_EFAULT;

    *start_out = s;
    return BANIX_OK;
}

/*
 * 第 4 条: 逐页查存在性 + PTE_USER (+ copy_to_user 的 PTE_WRITE)。
 * 覆盖 [start, start+n) 涉及到的每一个页: 从 start 所在页开始, 到 end-1 所在页为止。
 */
static int user_pages_ok(struct vspace *vs, uint64_t start, size_t n, int need_write)
{
    uint64_t end;
    uint64_t va;

    if (vs == NULL)
        return BANIX_EFAULT;                    /* 纯内核线程: 没有用户地址空间 */
    if (n == 0)
        return BANIX_OK;

    end = start + (uint64_t)n;

    for (va = start & UA_PAGE_MASK; va < end; va += UA_PAGE_SIZE) {
        uint64_t pa = 0;
        uint64_t flags = 0;

        if (vspace_query(vs, va, &pa, &flags) != BANIX_OK)
            return BANIX_EFAULT;                /* 未映射: 不做按需分页 */
        if ((flags & PTE_USER) == 0)
            return BANIX_EFAULT;                /* 内核页/只读内核映射 */
        if (need_write && (flags & PTE_WRITE) == 0)
            return BANIX_EFAULT;
    }

    return BANIX_OK;
}

int copy_from_user(void *dst, const void *user_src, size_t n)
{
    uint64_t start = 0;
    int rc;

    if (n == 0)
        return BANIX_OK;                        /* 规则 1: 空区间无需校验 */
    if (dst == NULL)
        return BANIX_EINVAL;                    /* 内核目标是调用方的错误 */

    rc = user_range_ok(user_src, n, &start);
    if (rc != BANIX_OK)
        return rc;

    struct kthread *me = sched_current();
    rc = user_pages_ok((me != NULL) ? me->vspace : NULL, start, n, 0);
    if (rc != BANIX_OK)
        return rc;

    /*
     * 预校验已全部通过: 只有这一次搬运可能缺页。走汇编 (带 .ex_table 登记),
     * 于是"校验之后页表又变了"只表现为 -EFAULT, 而不是内核态 panic。
     */
    if (uaccess_copy_asm(dst, (const void *)(uintptr_t)start, n) < 0)
        return BANIX_EFAULT;

    return BANIX_OK;
}

int copy_to_user(void *user_dst, const void *src, size_t n)
{
    uint64_t start = 0;
    int rc;

    if (n == 0)
        return BANIX_OK;
    if (src == NULL)
        return BANIX_EINVAL;

    rc = user_range_ok(user_dst, n, &start);
    if (rc != BANIX_OK)
        return rc;

    struct kthread *me = sched_current();
    struct vspace  *vs = (me != NULL) ? me->vspace : NULL;

    /*
     * 【2026-10-07 真机缺陷记录: 先补页, 再校验 —— 这才是 copy_to_user 的语义】
     *
     * 原来这里只做 user_pages_ok() 预校验, 不过就返回 -EFAULT。后果是
     * **"用户刚 brk 出来的堆, 第一次写"必然误报 EFAULT**, 因为那一页还没落。
     * 真机读数 (gcc -c):
     *     gcc 的 wait4 要把 status 写到 0x62a270 (它的 brk 堆区, 按需分页)
     *     ⇒ user_pages_ok 不过 ⇒ -EFAULT ⇒
     *     gcc: fatal error: failed to get exit status: Bad address
     * Linux 的语义是 **copy_to_user 替用户把缺的页补上, 然后继续拷** —— "用户刚
     * brk 出来的堆第一次写就该成功"正是靠它。
     *
     * 修法: 在正式校验之前, 逐页试着补; 补不了的页后面照样被 user_pages_ok 拒掉
     * (所以**不改变**任何"真的非法地址"的失败语义)。
     * err = 0x2 表示"写故障" (vspace_fault_in 只看 bit1=写 / bit0=已存在),
     * 它自己会对"不属于任何用户 VMA"的地址返回 ENOENT ⇒ 那种页补不了, 保持 EFAULT。
     * 注: 走的是**直接补页**, 不依赖 #PF 的 fixup 路径 —— 那一条我一开始想错了:
     * 预校验根本不让拷贝碰内存, 所以永远不会触发 #PF。
     */
    if (vs != NULL) {
        const uint64_t last = start + n;      /* user_range_ok 已保证不溢出 */
        extern int g_banix_verbose;
        extern int kprintf(const char *fmt, ...);   /* 本文件没包含 kprintf 的头 */

        /*
         * 逐页: 已映射就过; 未映射就**当场补**; 补不上才算失败。
         *
         * 【2026-10-07 关键修正】上一版这里把补页写成 `(void)vspace_fault_in(...)`
         * —— 补页失败**静默**, 然后下面整段 user_pages_ok 照旧拒 ⇒ 现场只剩一个
         * 没头没尾的 EFAULT (真机: gcc wait4 写 0x62a270 拿到 Bad address)。
         * 这与本会话反复栽的"失败路径不出声"是同一个错误, 所以现在:
         *   - 补页失败 ⇒ **立刻出声** (门控在 g_banix_verbose) 并明确返回 EFAULT;
         *   - 补页成功 ⇒ 这一页就算过了, 继续下一页。
         * 0x62a270 在 gcc 的 brk 区间 [0x600000, 0x21da000) 内, 本该补得上;
         * 若这次打出的 rc 是 -2(ENOENT), 就说明 brk 的 VMA 没盖住"长出来的那段"。
         */
        for (uint64_t p = start & ~0xFFFull; p < last; p += 4096ull) {
            if (user_pages_ok(vs, p, 1u, 1) == BANIX_OK)
                continue;

            const int frc = vspace_fault_in(vs, p, 0x2ull);

            if (frc != BANIX_OK) {
                if (g_banix_verbose) {
                    /* 进程身份 + break 状态一起打: 一次分清是 gcc 本体还是它的子进程,
                     * 以及那个进程眼中的堆区间是什么。me 就是本函数开头取到的当前线程。 */
                    kprintf("[uaccess] tid=%u page=0x%lx rc=%d (start=0x%lx n=%lu) "
                            "brk=0x%lx valid=%u vmabase=0x%lx\n",
                            (unsigned)(me != NULL ? me->id : 0u),
                            (unsigned long)p, frc,
                            (unsigned long)start, (unsigned long)n,
                            (unsigned long)(me != NULL ? me->brk : 0ull),
                            (unsigned)(me != NULL ? me->brk_valid : 0u),
                            (unsigned long)(me != NULL ? me->brk_vma_base : 0ull));
                }
                return BANIX_EFAULT;
            }
        }
    }

    rc = user_pages_ok(vs, start, n, 1);
    if (rc != BANIX_OK)
        return rc;

    /* 与 copy_from_user 同一条汇编, 只是用户地址在**目标**一侧 */
    {
        const long cr = uaccess_copy_asm((void *)(uintptr_t)start, src, n);

        if (cr < 0) {
            /*
             * 【临时诊断 2026-10-07】gcc 的 EFAULT 落在这里: 上面整段逐页校验都过了
             * (所以 [uaccess] 那三行从来没为 gcc 打过), 但真正拷贝时 uaccess_copy_asm
             * 仍然失败。把身份和范围打出来才能定案。
             */
            extern int g_banix_verbose;
            extern int kprintf(const char *fmt, ...);

            if (g_banix_verbose)
                kprintf("[ucopy] tid=%u start=0x%lx n=%lu ret=%ld brk=0x%lx "
                        "valid=%u vmabase=0x%lx\n",
                        (unsigned)(me != NULL ? me->id : 0u),
                        (unsigned long)start, (unsigned long)n, cr,
                        (unsigned long)(me != NULL ? me->brk : 0ull),
                        (unsigned)(me != NULL ? me->brk_valid : 0u),
                        (unsigned long)(me != NULL ? me->brk_vma_base : 0ull));

            return BANIX_EFAULT;
        }
    }

    return BANIX_OK;
}

/*
 * 从用户态拷一个以 NUL 结尾的字符串到内核缓冲。
 *
 * 语义 (阶段 6 修正版: 旧版要求 [user_src, user_src+max) **整段**已映射, 那是错的):
 *   1. max == 0 / dst == NULL -> BANIX_EINVAL;
 *   2. **起始字节**必须落在合法用户页且带 PTE_USER, 否则 EFAULT
 *      (低页/NULL/内核半区照旧一律拒);
 *   3. **逐页推进**: 只校验"真正要读到"的那一页 —— 每进入一个新页先
 *      vspace_query 查它存在且带 PTE_USER (**必须先下对齐**: paging_query_page()
 *      对未对齐的 va 返回 EINVAL, 拿原始指针去查会让每一个页内偏移的字符串都失败,
 *      这是阶段 6 真栽过的坑), 校验不过立刻 EFAULT;
 *   4. 遇到 NUL -> 成功返回 (拷贝已完成);
 *   5. 走满 max 字节仍无 NUL -> 截断: dst[max-1] = '\0' 并成功返回 (与旧行为一致);
 *   6. **不要求** [user_src, user_src+max) 整段已映射: 一个字符串合法地结束在映射区
 *      尾部 (argv 字符串就摆在用户栈页末尾), 不该因为后面那 max 字节里有未映射页
 *      而被拒 —— 这正是阶段 6 里 shell 的 SYS_open(argv[1]) 拿到 EFAULT 的原因。
 *
 * 阶段 7 起, 页内那一段字节的搬运走 uaccess_copy_str_asm() (带 .ex_table 登记):
 * 循环**按页分块**, 用"返回长度 < 本块长度"判断"这一块里遇到 NUL 了", 于是既能
 * 保留上面第 3 条的逐页校验, 又让真正的读指令有 fixup 背书。
 *
 * 出错时 dst 的内容 (对调用方可见的一致性策略):
 *   EFAULT 时 dst[0..k-1] 是失败前**已经读过**的前缀 (每个字节都校验过), dst 其余部分
 *   不被触碰。也就是"确定性的部分写": **调用方必须先判返回值再用 dst**。
 *   (现有调用方 proc.c / exec_source_vfs.c 都是先判 rc 再用 dst 的。)
 *
 * 只放宽这一个 API: copy_from_user / copy_to_user 是"拷贝 n 字节"的整段语义,
 * 它们的整段校验**故意保持不变** (见各自函数头)。
 */
int copy_str_from_user(char *dst, const char *user_src, size_t max)
{
    uint64_t start = 0;
    int rc;

    if (max == 0)
        return BANIX_EINVAL;                    /* 放不下 NUL, 约定不成立 */
    if (dst == NULL)
        return BANIX_EINVAL;                    /* 内核目标是调用方的错误 */

    /*
     * 只校验**起始字节**的范围 (NULL/低页/内核半区在这里被拒), 不要求整个窗口。
     * 逐页校验由下面循环在真正读之前完成 —— 这才是"字符串"该有的语义。
     */
    rc = user_range_ok(user_src, 1, &start);
    if (rc != BANIX_OK)
        return rc;

    struct kthread *me = sched_current();
    struct vspace  *vs = (me != NULL) ? me->vspace : NULL;

    for (size_t i = 0; i < max; ) {
        const uint64_t va = start + (uint64_t)i;

        /* 第一个字节 + 每个新页的开头: 先查表。同一页内已经验过了, 不重复查。 */
        if (i == 0 || UA_PAGE_OFF(va) == 0ull) {
            if (vs == NULL)
                return BANIX_EFAULT;            /* 纯内核线程: 没有用户地址空间 */

            uint64_t pa = 0;
            uint64_t flags = 0;

            /* **必须下对齐再查**: 见上面第 3 条的说明。 */
            const uint64_t page = va & UA_PAGE_MASK;

            if (vspace_query(vs, page, &pa, &flags) != BANIX_OK)
                return BANIX_EFAULT;            /* 页未映射: 不做按需分页 */
            if ((flags & PTE_USER) == 0)
                return BANIX_EFAULT;            /* 内核页不能当用户串读 */
        }

        /* 本页还能拷多少字节 (不超过剩余的 max) */
        size_t chunk = (size_t)(UA_PAGE_SIZE - UA_PAGE_OFF(va));
        if (chunk > max - i)
            chunk = max - i;

        const long got = uaccess_copy_str_asm(dst + i, (const char *)(uintptr_t)va, chunk);

        if (got < 0)
            return BANIX_EFAULT;                /* fixup 命中: 已校验前缀保留在 dst 里 */

        if ((size_t)got < chunk) {
            /*
             * 这一块里遇到 NUL: 汇编返回的是"不含 NUL 的长度"。
             * 再把 NUL 写一次是**幂等**的 (汇编通常已经写过), 这样"谁负责写结尾"
             * 不依赖两边对契约的同一理解 —— 不会因为一处理解偏差而拷出非 NUL 结尾的串。
             */
            dst[i + (size_t)got] = '\0';
            return BANIX_OK;
        }

        i += chunk;                             /* 本页没有 NUL: 进下一页继续 */
    }

    /* 扫满 max 字节都没有 NUL: 截断, 但仍以 NUL 结尾 */
    dst[max - 1] = '\0';
    return BANIX_OK;
}
