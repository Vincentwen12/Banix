/*
 * Banix — exec 内核核心 (x86_64, 阶段 6)
 *
 * 见 include/kernel/exec.h: 格式注册表 + 镜像来源回调, 两个解耦点。
 * 本文件是**格式无关**的: 它只知道"probe/load 两个回调", 不知道 .bex 或 ELF 的
 * 任何字节布局 (那两件事分别由 bex.c / elf.c 负责)。
 */

#include <kernel/exec.h>

#include <kernel/bex.h>
#include <kernel/elf.h>
#include <kernel/kheap.h>
#include <kernel/kprintf.h>
#include <kernel/log.h>
#include <kernel/kstring.h>
#include <kernel/paging.h>
#include <kernel/pmm.h>
#include <kernel/vspace.h>

#include <banix/error.h>

#include <stddef.h>
#include <stdint.h>

/* ===================================================================== */
/* 注册表                                                                */
/* ===================================================================== */

static const struct exec_format *g_formats[EXEC_MAX_FORMATS];
static uint32_t g_format_count;
static int      g_inited;

void exec_register_format(const struct exec_format *fmt)
{
    if (fmt == NULL || fmt->name == NULL || fmt->probe == NULL || fmt->load == NULL) {
        kprintf("exec: ignoring an invalid format registration\n");
        return;
    }

    /* 幂等: 同一个指针或同名格式只留一份 (exec_init 可能被重复调用) */
    for (uint32_t i = 0; i < g_format_count; i++) {
        if (g_formats[i] == fmt || strcmp(g_formats[i]->name, fmt->name) == 0)
            return;
    }

    if (g_format_count >= EXEC_MAX_FORMATS) {
        kprintf("exec: format registry full (%u), dropping \"%s\"\n",
                (unsigned)EXEC_MAX_FORMATS, fmt->name);
        return;
    }

    g_formats[g_format_count++] = fmt;
}

uint32_t exec_format_count(void)
{
    return g_format_count;
}

const char *exec_format_name_at(uint32_t i)
{
    return (i < g_format_count) ? g_formats[i]->name : NULL;
}

/* ===================================================================== */
/* 内置格式 1: .bex (自研, 优先)                                          */
/* ===================================================================== */

/* bex_probe 的语义是 "1 = 看起来是 .bex", 注册表要求 "0 = 认识" —— 适配一层。 */
static int ex_bex_probe(const void *img, size_t size)
{
    return bex_probe(img, size) ? 0 : BANIX_ENOEXEC;
}

static int ex_bex_load(const void *img, size_t size, struct vspace *vs,
                       uint64_t *entry, uint64_t *user_sp, uint64_t *brk,
                       struct elf_image *elf_out)
{
    /*
     * 不是 ELF ⇒ 没有任何解释器信息。必须**整体清零**, 而不是"什么都不写": 调用方的
     * 不变量是 elf.h 的 "has_interp == false ⇒ 其余字段全为 0", 留旧值会让上层的
     * has_interp 判断读到垃圾。elf_out == NULL 时一个字节都不碰 (既有调用方不变)。
     */
    if (elf_out != NULL) {
        uint8_t *p = (uint8_t *)elf_out;

        for (size_t i = 0; i < sizeof *elf_out; i++)
            p[i] = 0;
    }

    /* bex_load 自己就满足统一契约 (段 + 栈 + 初始 RSP; 失败只回滚自己映射的) */
    return bex_load(img, size, vs, entry, user_sp, brk);
}

static const struct exec_format g_bex_format = {
    "bex", ex_bex_probe, ex_bex_load
};

/* ===================================================================== */
/* 内置格式 2: ELF64 静态可执行 (阶段 4 的 elf.c)                          */
/* ===================================================================== */

/*
 * 便宜探测: 只看 ELF 头的前 20 字节 (e_ident + e_type + e_machine)。
 * 真正的校验 (PT_LOAD 对齐/重叠/entry/PT_INTERP...) 全在 elf_load 里, 这里只负责
 * "这是不是一个该交给 ELF 装载器的候选"。放在 exec.c 而不是 elf.c, 是为了不改
 * 阶段 4 已验收的文件。
 */
struct elf_probe_prefix {
    uint8_t  e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
} __attribute__((packed));

#define EI_CLASS 4u   /* e_ident[4] */
#define EI_DATA  5u   /* e_ident[5] */
#define ELFCLASS64 2u
#define ELFDATA2LSB 1u
#define ET_EXEC 2u
/*
 * ET_DYN (PIE / 共享对象) 也必须放行: Ubuntu jammy 的 coreutils/bash/python 全是
 * **PIE**, e_type=3。探测阶段只认 ET_EXEC 会让它们**在探测就被静默拒掉**
 * (没有 BAD() 打印, 只有一个 -ENOEXEC) —— 正是"看起来像加载器坏了"的那种症状。
 * 真正能不能装由 elf_load 决定 (它已支持 ET_DYN + load bias)。
 */
#define ET_DYN 3u
#define EM_X86_64 62u

static int ex_elf_probe(const void *img, size_t size)
{
    if (size < sizeof(struct elf_probe_prefix))
        return BANIX_ENOEXEC;

    const struct elf_probe_prefix *h = (const struct elf_probe_prefix *)img;

    if (h->e_ident[0] != 0x7fu || h->e_ident[1] != 'E' ||
        h->e_ident[2] != 'L' || h->e_ident[3] != 'F')
        return BANIX_ENOEXEC;
    if (h->e_ident[EI_CLASS] != ELFCLASS64 || h->e_ident[EI_DATA] != ELFDATA2LSB)
        return BANIX_ENOEXEC;
    if ((h->e_type != ET_EXEC && h->e_type != ET_DYN) || h->e_machine != EM_X86_64)
        return BANIX_ENOEXEC;

    return 0;
}

/* 把用户栈清零: "栈顶那一页全 0 = argc=0/argv={NULL}/envp={NULL}" 是 ABI 承诺,
 * 不该只依赖 PMM 的实现细节 (与 loader.c 的 zero_region 同理)。 */
static int zero_user_pages(struct vspace *vs, uint64_t vaddr, uint64_t len)
{
    for (uint64_t off = 0; off < len; off += 4096ull) {
        uint64_t pa = 0;
        uint64_t flags = 0;

        if (vspace_query(vs, vaddr + off, &pa, &flags) != BANIX_OK || pa == 0)
            return BANIX_EINVAL;

        uint8_t *dst = (uint8_t *)(uintptr_t)paging_phys_to_virt(pa);

        for (uint64_t j = 0; j < 4096ull; j++)
            dst[j] = 0u;
    }

    return BANIX_OK;
}

/*
 * ELF 适配器。elf_load 只装段, **不碰用户栈** (阶段 4 的 init_proc.c 是在它之后
 * 自己按 vspace.h 的固定布局映射的)。统一契约要求"成功时栈也已映射并给出 RSP",
 * 所以这里补上这一步。
 *
 * 阶段 7: 栈改成**惰性** —— 只立即映射初始 %rsp 所在的那一页
 *   [VSPACE_STACK_TOP - 4096, VSPACE_STACK_TOP), 初始 RSP = VSPACE_STACK_TOP - 4096;
 *   整段 [VSPACE_STACK_TOP - VSPACE_STACK_MAX, VSPACE_STACK_TOP) 登记成 VMA_STACK,
 *   其余页由首次访问的 #PF 补。**初始 RSP 那条契约一个字都没变**(见 vspace.h 的教训)。
 *
 * 顺序: **先 elf_load, 再映射栈那一页 + 登记 VMA**。这样失败时不需要回滚半截
 * (vspace_map_range 原子); 而 elf_load 失败时它自己已经回滚过它映射的段 (见 elf.h)。
 * 注意 VMA 是最后登记的: 登记之前的失败路径都不必撤它。
 */
static int ex_elf_load(const void *img, size_t size, struct vspace *vs,
                       uint64_t *entry, uint64_t *user_sp, uint64_t *brk,
                       struct elf_image *elf_out)
{
    struct elf_image out;

    int rc = elf_load(img, size, vs, &out);

    if (rc != BANIX_OK)
        return rc;

    /* 原样带出解释器信息 (elf.h: 装载器只报告"装在哪、从哪进") */
    if (elf_out != NULL)
        *elf_out = out;

    const uint64_t vma_len    = (uint64_t)VSPACE_STACK_MAX;      /* 栈向下能长到哪 */
    const uint64_t stack_base = VSPACE_STACK_TOP - vma_len;
    const uint64_t stack_page = VSPACE_STACK_TOP - 4096ull;      /* 初始 RSP 所在页 */

    /*
     * 段是否压在**栈区间**上? paging_map_page 对已映射的 VA 是**覆盖**语义且不归还
     * 旧物理页 (见 paging.c 的注释), 所以必须先查: 否则我们会把用户程序的段页
     * 悄悄顶掉 (那一页从此没人认领 = 泄漏), 或者反过来栈页被顶掉。
     * 惰性化之后栈区间更大了 (64 KiB), 所以这个检查也跟着按整段 VMA 走 —— 段落在
     * 栈的合法范围里, 迟早会被栈压掉, 直接拒掉这种镜像。
     */
    for (uint64_t off = 0; off < vma_len; off += 4096ull) {
        uint64_t pa = 0;
        uint64_t flags = 0;

        if (paging_query_page(vs->pml4_phys, stack_base + off, &pa, &flags) == BANIX_OK) {
            KTRACE("exec/elf: a segment overlaps the user stack at 0x%lx\n",
                    (unsigned long)(stack_base + off));
            return BANIX_ENOEXEC;
        }
    }

    /* 第一步: 映射初始 RSP 那一页 (进 Ring 3 就要用, 让它走缺页没有意义)。 */
    rc = vspace_map_range(vs, stack_page, 4096ull, PTE_USER | PTE_WRITE);
    if (rc != BANIX_OK) {
        KTRACE("exec/elf: mapping the initial stack page failed (%d)\n", rc);
        return rc;
    }

    rc = zero_user_pages(vs, stack_page, 4096ull);
    if (rc != BANIX_OK)
        return rc;                 /* 那一页已经映射好, 但内容不干净 -> 宁可失败 */

    /* 第二步: 登记整段栈 VMA (只登记, 不碰页表)。 */
    rc = vspace_vma_add(vs, stack_base, VSPACE_STACK_TOP, PTE_USER | PTE_WRITE, VMA_STACK);
    if (rc != BANIX_OK) {
        KTRACE("exec/elf: registering the user stack VMA failed (%d)\n", rc);
        return rc;
    }

    if (entry != NULL)
        *entry = out.entry;
    if (user_sp != NULL)
        *user_sp = stack_page;
    if (brk != NULL)
        *brk = out.brk_end;

    KTRACE("exec/elf: entry=0x%lx user_sp=0x%lx brk=0x%lx (stack %lu KiB, 1 page mapped)\n",
            (unsigned long)out.entry, (unsigned long)stack_page,
            (unsigned long)out.brk_end, (unsigned long)(vma_len / 1024u));

    return BANIX_OK;
}

static const struct exec_format g_elf_format = {
    "elf", ex_elf_probe, ex_elf_load
};

/* ===================================================================== */
/* 初始化与查询                                                          */
/* ===================================================================== */

void exec_init(void)
{
    if (g_inited)
        return;
    g_inited = 1;

    /* 顺序即优先级: .bex 优先, 然后 ELF (见 exec.h 的说明) */
    exec_register_format(&g_bex_format);
    exec_register_format(&g_elf_format);

    kprintf("exec: %u format(s) registered:", (unsigned)exec_format_count());
    for (uint32_t i = 0; i < exec_format_count(); i++)
        kprintf(" %s", exec_format_name_at(i));
    kprintf("\n");
}

/*
 * 失败时的格式轨迹 (task-81): 把每个注册格式对这份镜像的**探针结果**打在一行里。
 * 为什么不叫 faults=/fixups=: 那两个 token 属于 #PF 覆盖审计, 混用会被误读。
 * 措辞沿用既有的 `exec: ...` 前缀, 只加一行; 成功路径完全不调用本函数。
 */
static void ex_trace_formats(const void *img, size_t size, const char *why)
{
    kprintf("exec: format trace (%s):", why);
    for (uint32_t i = 0; i < g_format_count; i++)
        kprintf(" %s.probe=%d", g_formats[i]->name,
                g_formats[i]->probe(img, size));
    kprintf("\n");
}

const char *exec_probe_only(const void *img, size_t size)
{
    if (img == NULL || size == 0)
        return NULL;

    for (uint32_t i = 0; i < g_format_count; i++) {
        if (g_formats[i]->probe(img, size) == 0)
            return g_formats[i]->name;
    }

    return NULL;
}

int exec_load_image(const void *img, size_t size, struct vspace *vs,
                    uint64_t *entry, uint64_t *user_sp, uint64_t *brk,
                    const char **fmt_out, struct exec_image_info *info_out)
{
    if (img == NULL || size == 0 || vs == NULL)
        return BANIX_EINVAL;

    /* 失败时不留过期结果 (与 *fmt_out 同一条纪律); NULL 时一个字节都不碰 */
    if (info_out != NULL) {
        uint8_t *p = (uint8_t *)info_out;

        for (size_t i = 0; i < sizeof *info_out; i++)
            p[i] = 0;
    }

    /* 失败时绝不留过期的格式名 */
    if (fmt_out != NULL)
        *fmt_out = NULL;

    if (g_format_count == 0) {
        kprintf("exec: no format registered (exec_init() not called?)\n");
        return BANIX_ENOEXEC;
    }

    for (uint32_t i = 0; i < g_format_count; i++) {
        const struct exec_format *f = g_formats[i];

        if (f->probe(img, size) != 0)
            continue;

        /*
         * 认出来了就由它负责到底: 装载失败**不再**尝试后面的格式 ——
         * "认出来了但内容坏了"应当明确失败, 而不是被别的格式重新解释一遍
         * (那正是安全漏洞的温床: 同一串字节被两种格式理解)。
         */
        int rc = f->load(img, size, vs, entry, user_sp, brk,
                         (info_out != NULL) ? &info_out->elf : NULL);

        if (rc != BANIX_OK) {
            /* 响亮失败 (task-81): 这一行走的就是"试了哪些格式、各自返回什么"。
             * 上面那个 bug 的现场正是靠它一眼定位 —— 表象是 ELF 拒绝, 实际是 bex
             * 已经装载成功。只在失败路径打印, 成功路径零新增输出。 */
            ex_trace_formats(img, size, f->name);
            return rc;
        }

        if (fmt_out != NULL)
            *fmt_out = f->name;

        /*
         * ---- L1b: 主程序 ELF 头的 e_phnum / e_phentsize ----
         *
         * 为什么在这里读: 镜像缓冲只在本函数手上 (exec_load_path 读完立即 kfree),
         * 调用方拿不到字节, 而 AT_PHNUM 正是来自 e_phnum。e_phentsize **不做硬编码
         * 假设** —— 不等于 56 (ELF64) 就明确失败, 免得把错位的 phdr 表交给 rtld。
         * info_out == NULL 时整段不执行 ⇒ 既有调用方逐字节等价。
         */
        if (info_out != NULL) {
            const uint8_t *h = (const uint8_t *)img;

            /*
             * ⚠ 这一段**只能对 ELF 镜像**执行: 它读的是 ELF 的 e_phentsize(0x36) 与
             * e_phnum(0x38)。曾经的写法是"只要 info_out != NULL 就读", 于是**一个已经
             * 完全装载成功的 .bex** 也被它否掉 —— BEX 头对应字节恰好是 0, 日志表现为
             *     bex: loaded entry=... (上一行: 装载成功)
             *     exec: ELF e_phentsize=0 (want 56) - refusing
             *     sys_spawn: cannot load "/bin/shell.bex" (-12)
             * 症状全指向 ELF, 真凶却是"对不是 ELF 的镜像做 ELF 检查"。
             * 判据用**镜像自己的魔数**, 不用格式名: 名字是可改的字符串, 魔数是字节。
             */
            const int is_elf = (size >= 4u && h[0] == 0x7Fu &&
                                h[1] == 'E' && h[2] == 'L' && h[3] == 'F');

            if (is_elf) {
                if (size < 64u)
                    return BANIX_ENOEXEC;

                uint16_t phentsize = (uint16_t)((uint16_t)h[0x36] |
                                                ((uint16_t)h[0x37] << 8));
                uint16_t phnum     = (uint16_t)((uint16_t)h[0x38] |
                                                ((uint16_t)h[0x39] << 8));

                if (phentsize != 56u) {
                    kprintf("exec: ELF e_phentsize=%u (want 56) - refusing\n",
                            (unsigned)phentsize);
                    return BANIX_ENOEXEC;
                }

                info_out->main_phentsize = phentsize;
                info_out->main_phnum     = phnum;
            }
        }

        return rc;
    }

    /* 没有任何格式认领这份镜像: 同样把轨迹打出来 (否则只看到一句 ENOEXEC)。 */
    ex_trace_formats(img, size, "no format claimed it");
    return BANIX_ENOEXEC;
}

int exec_load_path(const struct exec_source *src, const char *path,
                   struct vspace *vs, uint64_t *entry, uint64_t *user_sp,
                   uint64_t *brk, const char **fmt_out,
                   struct exec_image_info *info_out)
{
    if (src == NULL || src->read_all == NULL || path == NULL || vs == NULL)
        return BANIX_EINVAL;

    void  *buf  = NULL;
    size_t size = 0;

    int rc = src->read_all(path, &buf, &size, src->ctx);

    if (rc != BANIX_OK)
        return rc;      /* 读失败: 不探测、不装载、也不释放 (来源没交出缓冲) */

    if (buf == NULL || size == 0) {
        kprintf("exec: source returned an empty image for \"%s\"\n", path);

        if (buf != NULL)
            kfree(buf);     /* 来源给了缓冲却又说 0 长度: 释放它, 别泄漏 */

        return BANIX_ENOEXEC;
    }

    rc = exec_load_image(buf, size, vs, entry, user_sp, brk, fmt_out, info_out);

    /* 约定 (见 exec.h): 缓冲由 exec 释放, 成功失败都要放 */
    kfree(buf);

    return rc;
}
