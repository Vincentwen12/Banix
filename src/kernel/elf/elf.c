/*
 * Banix — ELF64 静态可执行加载器 (阶段 4)
 *
 * 契约见 include/kernel/elf.h (已冻结)。三条硬要求, 实现时逐条落到代码里:
 *
 *   1. **绝不 panic**: 所有失败都是负错误码 + 一行 kprintf 说明原因。
 *      加载器跑在 exec 路径上, 一个畸形文件不该把整机带走。
 *   2. **绝不留下半装的地址空间**: 任何失败都把**本次**映射的页 unmap 并归还 PMM。
 *      为此把所有校验放在映射之前 (第一遍只读 image), 映射阶段只可能因 ENOMEM 或
 *      页表分配失败而中断, 那时按"每段已映射页数的前缀"精确回滚。
 *   3. 只支持静态 ET_EXEC (小端 x86_64): PT_INTERP / PT_DYNAMIC / ET_DYN / ET_REL
 *      一律 -BANIX_ENOEXEC。
 *
 * 为什么不用 vspace_map_range() 逐段映射: 加载器需要知道每一页的**物理地址**才能
 * 经 HHDM 别名把文件内容拷进去 (不能靠切 CR3 去写用户虚拟地址 —— 那会污染当前
 * 地址空间)。所以这里自己 pmm_alloc_page() + paging_map_page(), 回滚也自己按
 * 前缀精确做。
 */

#include <kernel/elf.h>

#include <banix/error.h>
#include <banix/linux.h>        /* LINUX_PROT_READ/EXEC 与 LINUX_MAP_PRIVATE/FIXED: vspace_mmap 认的位值 */
#include <kernel/kheap.h>       /* kmalloc/kfree: 读 ld.so 头部的小缓冲 */
#include <kernel/kprintf.h>
#include <kernel/log.h>
#include <kernel/kstring.h>
#include <kernel/paging.h>
#include <kernel/pmm.h>
#include <kernel/vfs.h>         /* vfs_open/vfs_read/vfs_close */
#include <kernel/vspace.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * error.h 现在已有 BANIX_ENOEXEC (-12)。这个 #ifndef 兜底留着是无害的:
 * 它让本文件在"error.h 还没补"的中间状态下也能独立编过, 且一旦头里有定义就自动
 * 让位 (值也一致, 已与 Lead 对过)。
 */
#ifndef BANIX_ENOEXEC
#define BANIX_ENOEXEC (-12)
#endif

/* ---------------------------------------------------------------- ELF 常量 */

#define EI_CLASS   4
#define EI_DATA    5

#define ELFCLASS64 2
#define ELFDATA2LSB 1

#define ET_EXEC    2
#define EM_X86_64  0x3E

#define PT_LOAD    1
#define PT_DYNAMIC 2
#define PT_INTERP  3

#define PF_X       1
#define PF_W       2

#define EHDR_SIZE  64
#define PHDR_SIZE  56

/* e_type: 静态可执行 vs 动态可执行/共享对象 (PIE)。ET_DYN 用 0x50000000 作装载基址。 */
#define ET_DYN     3
/* ET_DYN(主程序/共享对象) 的装载基址 —— **单一来源**。三处用它: 段循环的 bias、
 * out->entry、out->main_phdr。散落三份字面量就是本会话反复咬的"数值漂移"。
 * 选 0x50000000 的理由: Banix 用户窗口上界 VSPACE_STACK_TOP = 0x7ffff000;
 * ld.so 用 0x60000000, 两者相隔 256 MiB, 互不冲突。 */
#define ET_DYN_LOAD_BASE 0x50000000ull

/*
 * 编译期不变式 (task-A 硬化): 用户基址必须留在**栈区之下**的用户窗口内, 且与内核高半区
 * 完全无关。Banix 的内核在 0xffff800000000000 以上的高半区 (HHDM), 用户窗口上界是
 * VSPACE_USER_TOP(512 GiB), brk/匿名区的硬上界是 VSPACE_STACK_TOP (vspace.h 的
 * vspace_vma_add 契约), brk 自身另有 `>= VSPACE_STACK_TOP - VSPACE_STACK_MAX` 的守卫
 * (exec/proc.c) ⇒ 参考实现那种"用户 brk 顶掉内核恒等映射 HEAP_BASE=0x800000"的故障
 * 在本布局下**不可能发生**: 内核没有任何东西住在用户窗口里。
 * 这三个不等式写死在这里: 将来谁改基址或栈区大小, **编译期就红**, 而不是真机 triple fault。
 */
_Static_assert(ET_DYN_LOAD_BASE < VSPACE_STACK_TOP,
               "PIE base must stay below the user stack top");
_Static_assert(ET_DYN_LOAD_BASE + VSPACE_STACK_MAX < VSPACE_STACK_TOP,
               "PIE base + stack-sized brk room must not reach the stack guard");
_Static_assert(ET_DYN_LOAD_BASE < VSPACE_USER_TOP,
               "PIE base must stay inside the user window");

/*
 * 上限 (拒绝清单里的 "e_phnum 合理"): 真实静态可执行只有个位数的 program header;
 * 表长或段数超限说明这是畸形/恶意文件, 直接拒。也顺便给两遍扫描一个硬上界。
 */
#define MAX_PHDRS      512u
#define MAX_LOAD_SEGS  16u

/* brk: 各段末端向上对齐到 2 MiB (见 vspace.h 的用户布局约定)。 */
#define BRK_ALIGN      0x200000ULL

struct elf64_ehdr {
    uint8_t  e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} __attribute__((packed));

struct elf64_phdr {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} __attribute__((packed));

_Static_assert(sizeof(struct elf64_ehdr) == EHDR_SIZE, "ELF64 ehdr must be 64 bytes");
_Static_assert(sizeof(struct elf64_phdr) == PHDR_SIZE, "ELF64 phdr must be 56 bytes");

/* 一个被接受的 PT_LOAD 段 (页范围) + 本次已映射的页数 (回滚用)。 */
struct load_seg {
    uint64_t vaddr;        /* 段起始, 4 KiB 对齐 */
    uint64_t end;          /* vaddr + memsz (entry 判定与 brk 用) */
    uint64_t page_end;     /* 页对齐末端 (exclusive), 映射范围 */
    uint64_t offset;       /* p_offset */
    uint64_t filesz;
    uint64_t pages_mapped; /* 本次调用已经映射成功的页数 (前缀回滚的游标) */
    uint32_t flags;
};

static uint64_t align_up(uint64_t v, uint64_t a)
{
    return (v + (a - 1)) & ~(a - 1);
}

/* 段必须整体落在合法用户区间 [VSPACE_MIN_ADDR, VSPACE_USER_TOP) 内。 */
static bool is_user_range(uint64_t start, uint64_t len)
{
    if (start < VSPACE_MIN_ADDR || start >= VSPACE_USER_TOP)
        return false;
    return len <= VSPACE_USER_TOP - start;
}

/*
 * 【为什么 BAD() 用 kprintf 而不是 KTRACE】(2026-10-06 真机教训, 我自己踩的)
 *
 * BAD() 是**装载失败**的诊断出口 —— 它前面一定跟着一句"到底是什么格式不合法"
 * (bad magic / PT_LOAD 越界 / 入口不在可执行段内 ...)。它**必须无条件打印**。
 *
 * 我加日志门控时把这里也换成了 KTRACE, 后果是默认安静下**每一条装载失败的原因
 * 都被静默吞掉**: 真机 `gcc` 被拒时日志里只有孤零零一句
 *     sys_exec: cannot load "/usr/bin/gcc" (-12) - current image untouched
 * 没有任何原因 —— 而 `elf.probe=0` 说明 ELF 探测是**通过**的, 于是完全无从下手。
 * 这条与"失败路径保留 kprintf"的纪律完全一致: 门控只能关**成功路径的流水**,
 * 不能关**失败原因**。改回来。
 */
#define BAD(...)                              \
    do {                                      \
        kprintf("elf: " __VA_ARGS__);         \
        return BANIX_ENOEXEC;                 \
    } while (0)

/* ---------------------------------------------------------------- 加载 */

/*
 * PT_INTERP 的解释器路径上限 (L1a)。
 *
 * 定义在本地并加 #ifndef: 与 VFS_PATH_MAX (include/kernel/vfs.h, 256) 同值 —— 解释器
 * 路径最终要交给 VFS 打开, 比 VFS 能装下的还长就没有意义。等 linux ABI 头正式收编它
 * (include/banix/linux.h) 时, 这里会被那个定义接管, 不需要再改本文件。
 */
#ifndef LINUX_PATH_MAX
#define LINUX_PATH_MAX 256
#endif

/*
 * 从一个 PT_INTERP 段里取出解释器路径字符串 (**只解析, 不装载**)。
 *
 * 契约 (docs/linux-abi-l1.md 第 1 步):
 *   - 字符串在**文件映像内**: 先比 p_offset 再减法 (与 PT_LOAD 的范围检查同一套写法),
 *     绝不读越界内存;
 *   - 必须在 p_filesz 内出现 NUL (越界/无 NUL/超长/空串都是 -EINVAL, 该码由调用方返回);
 *   - 长度上限 LINUX_PATH_MAX (含结尾 NUL 必须放得下);
 *   - **绝不 panic** —— 这是来自用户文件的内容, 坏文件只能得到一个负错误码。
 */
static int elf_interp_path(const void *image, size_t size,
                           const struct elf64_phdr *ph, char *out, size_t out_sz)
{
    if (ph->p_filesz == 0)
        return BANIX_EINVAL;                    /* 空段: 没有字符串可指 */

    if (ph->p_offset > (uint64_t)size || ph->p_filesz > (uint64_t)size - ph->p_offset)
        return BANIX_EINVAL;                    /* 文件范围越界 */

    if (ph->p_filesz > (uint64_t)out_sz)
        return BANIX_EINVAL;                    /* 超长: 含 NUL 放不进 out */

    const char *s = (const char *)image + ph->p_offset;
    size_t n = (size_t)ph->p_filesz;
    size_t len = 0;

    while (len < n && s[len] != '\0')
        len++;

    if (len == n)
        return BANIX_EINVAL;                    /* p_filesz 内没有 NUL 结尾 */
    if (len == 0)
        return BANIX_EINVAL;                    /* 空路径不是解释器 */

    memcpy(out, s, len + 1);
    return BANIX_OK;
}

/*
 * ---- P1-L1b: 把 PT_INTERP 指定的解释器 (ld.so) 真的装载起来 ----
 *
 * 边界 (Lead 裁定): 这里**只装载**; 摆栈 / auxv / 选入口 / 跳转归调用方 (exec 层)。
 *
 * 地址决定 (与上一轮说法不同, 照 Lead 的 L1b-T2): 基址用 **0x60000000** 而**不是**
 * 0x7F0000000000 —— Banix 的 mmap 窗口是 [0x1000, VSPACE_STACK_TOP=0x7ffff000), 0x7F...
 * 会被 mmap_range_allowed 直接拒。ld.so 是 ET_DYN/PIC, 任意页对齐地址都合法。
 *
 * 为什么不用手写"按 p_offset%4096 对齐拷贝 / p_memsz 尾部补零": vspace_mmap 自己会
 * 用 vfs_lseek(fd, off) + vfs_read 把内容灌进页面, 短读尾部保持 PMM 的清零结果
 * (vspace.h:225-229), 且它已被真机验证过 (含跨 8 页的真文件)。
 *
 * 失败语义: 打不开文件 -> -BANIX_ENOENT (绝不 panic); 头部坏 -> -BANIX_ENOEXEC;
 * vspace_mmap 返回负值 -> **原样返回它的 rc** (现在那是能诊断的真码, 不要吞)。
 */
#define ELF_INTERP_BASE   0x60000000ull
#define ELF_INTERP_HDRMAX 4096u

static int elf_load_interp(struct vspace *vs, const char *path, struct elf_image *out)
{
    int fd = -1;
    int rc = vfs_open(path, BANIX_O_RDONLY, 0, &fd);
    if (rc != BANIX_OK) {
        KTRACE("elf: cannot open interpreter \"%s\" (rc=%d)\n", path, rc);
        return BANIX_ENOENT;                 /* 路径不存在: 明确码, 不是 panic */
    }

    uint8_t *hdr = (uint8_t *)kmalloc(ELF_INTERP_HDRMAX);
    if (hdr == NULL) {
        (void)vfs_close(fd);
        return BANIX_ENOMEM;
    }

    long got = vfs_read(fd, hdr, ELF_INTERP_HDRMAX);
    if (got < (long)EHDR_SIZE) {
        KTRACE("elf: interpreter \"%s\" too short (read %ld)\n", path, got);
        kfree(hdr); (void)vfs_close(fd);
        return BANIX_ENOEXEC;
    }

    const struct elf64_ehdr *ieh = (const struct elf64_ehdr *)hdr;

    if (ieh->e_ident[0] != 0x7F || ieh->e_ident[1] != 'E' ||
        ieh->e_ident[2] != 'L' || ieh->e_ident[3] != 'F' ||
        ieh->e_ident[EI_CLASS] != ELFCLASS64 || ieh->e_ident[EI_DATA] != ELFDATA2LSB ||
        ieh->e_machine != EM_X86_64 || ieh->e_phentsize != PHDR_SIZE ||
        ieh->e_phnum == 0 || ieh->e_phnum > MAX_PHDRS) {
        KTRACE("elf: interpreter \"%s\" is not a usable ELF64 x86_64 object\n", path);
        kfree(hdr); (void)vfs_close(fd);
        return BANIX_ENOEXEC;
    }

    uint64_t phnum = ieh->e_phnum;
    uint64_t phoff = ieh->e_phoff;
    if (phoff > (uint64_t)got || phnum * PHDR_SIZE > (uint64_t)got - phoff) {
        KTRACE("elf: interpreter phdr table outside the %u-byte window\n", (unsigned)got);
        kfree(hdr); (void)vfs_close(fd);
        return BANIX_ENOEXEC;
    }

    /* AT_PHDR 的推导: ET_DYN 的段按 `base + p_vaddr` 装载, 所以**装载偏置** = 映像里
       第一个文件偏移为 0 的 PT_LOAD 的 p_vaddr (通常所有段的 p_vaddr 同减这个值)。
       程序头表的虚拟地址 = bias + e_phoff。 */
    uint64_t bias = 0;
    bool bias_set = false;
    for (uint64_t i = 0; i < phnum && !bias_set; i++) {
        const struct elf64_phdr *ph =
            (const struct elf64_phdr *)(hdr + phoff + i * PHDR_SIZE);
        if (ph->p_type == PT_LOAD && ph->p_offset == 0) {
            bias = ph->p_vaddr;
            bias_set = true;
        }
    }

    uint64_t nload = 0;
    for (uint64_t i = 0; i < phnum; i++) {
        const struct elf64_phdr *ph =
            (const struct elf64_phdr *)(hdr + phoff + i * PHDR_SIZE);
        if (ph->p_type != PT_LOAD || ph->p_memsz == 0)
            continue;

        uint64_t va_out = 0;

        /*
         * 段可能**不在页首** (ld.so 真有 PT_LOAD p_vaddr=0x38620): MAP_FIXED 要求 va 页对齐,
         * 直接把 ELF_INTERP_BASE + p_vaddr 交给 vspace_mmap 会被判 -EINVAL (真机就是这样红的)。
         *
         * 两边**同时** align_down, 页内偏移自动保持一致:
         *   ELF 不变量 (p_vaddr - p_offset) 是页的整数倍
         *   ⇒ (bias + p_vaddr) - align_down(p_offset) 的页内部分与原来相同;
         *   vspace_mmap 从 off 读、从 va 起一页一页灌, 页内位置自然对上;
         *   p_memsz > p_filesz 的尾部由 pmm 的清零页保证为 0。
         */
        if (((ph->p_vaddr - ph->p_offset) & 0xFFFull) != 0) {
            KTRACE("elf: interp PT_LOAD[%lu] breaks the ELF invariant "
                    "(vaddr=0x%lx off=0x%lx)\n",
                    (unsigned long)i, (unsigned long)ph->p_vaddr,
                    (unsigned long)ph->p_offset);
            kfree(hdr); (void)vfs_close(fd);
            return BANIX_ENOEXEC;
        }

        const uint64_t iva  = ELF_INTERP_BASE + (ph->p_vaddr & ~(uint64_t)0xFFFull);
        const uint64_t iend = ELF_INTERP_BASE + align_up(ph->p_vaddr + ph->p_memsz, 4096);
        const uint64_t ioff = ph->p_offset & ~(uint64_t)0xFFFull;

        /*
         * 段属性必须**照 p_flags 来** —— 不能一律 R|X。
         * ld.so 有独立的 RW 段 (.data/.bss, 实测 vaddr=0x38620 memsz=0x2cb8):
         * 把它映成只读, ld.so 一写自己的数据就吃**写保护** #PF (err=0x7 => P=1|W=1|U=1,
         * 也就是"页存在但不许写"), 而 vspace_fault_in 对这种情况按契约返回 -ENOENT
         * ⇒ 用户态看到 SIGSEGV(139)。这个症状极易被误读成"页没映射"。
         * 与主程序路径 (segs[].flags -> leaf_flags) 保持同一套判定: PF_W => 可写,
         * 非 PF_X => NX (由 vspace_prot_to_pte 加)。
         */
        uint64_t iprot = LINUX_PROT_READ;
        if ((ph->p_flags & PF_W) != 0)
            iprot |= LINUX_PROT_WRITE;
        if ((ph->p_flags & PF_X) != 0)
            iprot |= LINUX_PROT_EXEC;

        rc = vspace_mmap(vs, iva, (size_t)(iend - iva), iprot,
                         LINUX_MAP_PRIVATE | LINUX_MAP_FIXED,
                         fd, ioff, &va_out);
        if (rc != BANIX_OK) {
            KTRACE("elf: interp PT_LOAD[%lu] mmap(va=0x%lx len=0x%lx off=0x%lx) rc=%d\n",
                    (unsigned long)i, (unsigned long)iva,
                    (unsigned long)(iend - iva), (unsigned long)ioff, rc);
            kfree(hdr); (void)vfs_close(fd);
            return rc;                       /* 原样上报真码 (不吞) */
        }
        nload++;

        /*
         * ---- BSS 尾部显式清零 (W1 根因修复) ----
         *
         * 为什么必须做: vspace_mmap 的文件填充把**整个映射范围**从文件读满 (它只知道 fd+off,
         * 不知道 p_filesz)。ld.so 段4 实测 filesz=0x2af0 / memsz=0x2cb8 ⇒ 456 字节 BSS, 而
         * 文件在该区间**还有内容** (后续节的字节) ⇒ 那 456 字节被填成了文件数据 ⇒ 解释器
         * 全局数据污染 ⇒ 启动判废、exit_group(127)、零 openat 命中。因此映射成功后, 把
         * [p_vaddr+p_filesz, p_vaddr+p_memsz) 这一段**显式清零** (逐页, 跨页安全)。
         *
         * 手法与 exec.c 的 zero_user_pages 一致: vspace_query 取物理帧, 再从 HHDM 别名清零。
         * 失败时**原样返回 rc, 绝不 panic**。
         */
        /*
         * 段尾清零。**上界是"页对齐末端" iend, 不是只到 p_memsz** —— 这是真机诊断挖出来的:
         * ld.so 段4 实测 `filesz=0x2af0 / memsz=0x2cb8`, 段末 VA = 0x3b2d8; 而它**实际用到了
         * 段末之后**的位置 (真机 `%r15=0x6003b2e0`、`%rcx=0x6003b320`, 都越过 0x3b2d8) ——
         * 那些字节落在**同一个页的页尾**里。只清到 p_memsz 时, 它们仍是 vspace_mmap 从文件
         * 拷来的**残留字节** (真机在那里读出了 ASCII 文本 "art"), ld.so 把文本当指针用 =>
         * 非规范地址 => #GP => SIGSEGV(139)。
         * 真 Linux 的 elf_map 会把最后一个页的剩余部分一起零掉, 这里与它对齐。
         */
        {
            uint64_t z0 = ELF_INTERP_BASE + ph->p_vaddr + ph->p_filesz;
            uint64_t z1 = iend;

            for (uint64_t page = z0 & ~(uint64_t)0xFFFull; page < z1; page += 4096u) {
                uint64_t pa = 0, pfl = 0;
                int qrc = vspace_query(vs, page, &pa, &pfl);
                if (qrc != BANIX_OK || pa == 0) {
                    KTRACE("elf: interp BSS zero: vspace_query(0x%lx) rc=%d pa=0x%lx\n",
                            (unsigned long)page, qrc, (unsigned long)pa);
                    kfree(hdr); (void)vfs_close(fd);
                    return (qrc != BANIX_OK) ? qrc : BANIX_EINVAL;
                }

                uint64_t from = (page > z0) ? page : z0;
                uint64_t to   = ((page + 4096u) < z1) ? (page + 4096u) : z1;
                if (to <= from)
                    continue;

                uint8_t *kva = (uint8_t *)paging_phys_to_virt(pa);
                memset(kva + (from - page), 0, (size_t)(to - from));
            }
        }
    }

    if (nload == 0) {
        KTRACE("elf: interpreter \"%s\" has no PT_LOAD segment\n", path);
        kfree(hdr); (void)vfs_close(fd);
        return BANIX_ENOEXEC;
    }

    /* 先把需要的东西抄进局部变量, **再**释放 hdr (否则 ih 是 use-after-free)。
     * ld.so 被映射到 ELF_INTERP_BASE ⇒ 它的入口**必须加基址**: ld.so 是 ET_DYN, e_entry
     * 是镜像内偏移 (实测 0x202b0)。漏加基址的症状 = 内核跳到未映射的 0x202b0 ⇒ 子进程
     * 立刻 SIGSEGV(139), 而装载日志一切正常 —— 极难查, 所以这行要和 ie_phdr 一样带上基址。 */
    uint64_t ie_entry = ELF_INTERP_BASE + ieh->e_entry;
    uint64_t ie_phdr  = ELF_INTERP_BASE + bias + phoff;
    kfree(hdr);
    (void)vfs_close(fd);

    out->has_interp   = true;
    out->interp_base  = ELF_INTERP_BASE;
    out->interp_entry = ie_entry;
    out->interp_phdr  = ie_phdr;
    {
        size_t n = sizeof out->interp_path - 1u;
        size_t k = 0;
        while (k < n && path[k] != '\0') { out->interp_path[k] = path[k]; k++; }
        out->interp_path[k] = '\0';
    }

    KTRACE("[interp] loaded base=0x%lx entry=0x%lx phdr=0x%lx main_phdr=0x%lx\n",
            (unsigned long)out->interp_base, (unsigned long)out->interp_entry,
            (unsigned long)out->interp_phdr, (unsigned long)out->main_phdr);
    return BANIX_OK;
}

int elf_load(const void *image, size_t size, struct vspace *vs, struct elf_image *out)
{
    if (image == NULL || vs == NULL || out == NULL || vs->pml4_phys == 0)
        return BANIX_EINVAL;

    /*
     * P1-L1b: 解释器相关字段先清零。不变量是"has_interp == false ⇒ 其余全 0", 这样
     * 既有调用方(从未见过这些字段)读到的也是确定值, 而不是它们栈上的垃圾。
     * 静态路径 (.bex/init/既有程序) 的返回码与行为一个字都不变。
     */
    out->has_interp     = false;
    out->interp_path[0] = '\0';
    out->interp_base    = 0;
    out->interp_entry   = 0;
    out->interp_phdr    = 0;
    out->main_phdr      = 0;

    if (size < EHDR_SIZE)
        BAD("image too small (%lu bytes) for an ELF64 header\n", (unsigned long)size);

    const struct elf64_ehdr *eh = (const struct elf64_ehdr *)image;

    /* ---- 1) 头部校验 (逐条对应 elf.h 的拒绝清单) ---- */
    if (eh->e_ident[0] != 0x7F || eh->e_ident[1] != 'E' ||
        eh->e_ident[2] != 'L' || eh->e_ident[3] != 'F')
        BAD("bad magic\n");
    if (eh->e_ident[EI_CLASS] != ELFCLASS64)
        BAD("not ELFCLASS64 (class=%u)\n", (unsigned)eh->e_ident[EI_CLASS]);
    if (eh->e_ident[EI_DATA] != ELFDATA2LSB)
        BAD("not little-endian (data=%u)\n", (unsigned)eh->e_ident[EI_DATA]);
    if (eh->e_machine != EM_X86_64)
        BAD("not x86_64 (machine=0x%x)\n", (unsigned)eh->e_machine);
    /*
     * ET_DYN (PIE) 必须放行: 段循环按 `bias + p_vaddr` 映射 (见 ET_DYN_LOAD_BASE),
     * out->entry 也已加 bias。只认 ET_EXEC 会把 Ubuntu jammy 的 coreutils/bash/python
     * **全部**挡在门外 (它们都是 PIE) —— 而且这道闸在探测阶段之后才触发, 症状是
     * "探测通过、装载报 ENOEXEC", 很容易被误判成加载器坏了。
     */
    if (eh->e_type != ET_EXEC && eh->e_type != ET_DYN)
        BAD("not ET_EXEC/ET_DYN (type=%u)\n", (unsigned)eh->e_type);
    if (eh->e_phentsize != PHDR_SIZE)
        BAD("bad e_phentsize=%u\n", (unsigned)eh->e_phentsize);
    if (eh->e_phnum > MAX_PHDRS)
        BAD("too many program headers (%u)\n", (unsigned)eh->e_phnum);

    uint64_t phnum = eh->e_phnum;
    uint64_t phoff = eh->e_phoff;
    if (phnum != 0) {
        /* 表必须完整落在 image 内 (先比 phoff 再减法, 避免任何溢出)。 */
        uint64_t phbytes = phnum * PHDR_SIZE;
        if (phoff > (uint64_t)size || phbytes > (uint64_t)size - phoff)
            BAD("program header table out of image (off=0x%lx num=%lu size=%lu)\n",
                (unsigned long)phoff, (unsigned long)phnum, (unsigned long)size);
    }

    /* ---- 2) 第一遍: 只读校验, 收集 PT_LOAD, 查重叠 / entry / brk ----
     * 这一步**不动地址空间**, 所以任何校验失败都天然是"零副作用"的。
     */
    struct load_seg segs[MAX_LOAD_SEGS];
    uint64_t nsegs = 0;
    uint64_t brk_max = 0;
    bool entry_ok = false;
    bool has_exec_seg = false;

    for (uint64_t i = 0; i < phnum; i++) {
        const struct elf64_phdr *ph =
            (const struct elf64_phdr *)((const uint8_t *)image + phoff + i * PHDR_SIZE);

        /*
         * ---- PT_INTERP: L1a 只**解析**路径, 不装载 ----
         *
         * 为什么要单独一支: 静态可执行 (.bex / init / 既有程序) 根本没有这个段, 所以
         * 这一支只对"动态链接的可执行"生效 —— 既有路径的返回码/打印一个字都不变。
         * 解析成功 ⇒ 打 [interp] path=<路径> 并返回 -ENOSYS (**明确**的"还没实现"),
         * 装载解释器 + 跳转 + 16 项 auxv 是 docs/linux-abi-l1.md 的第二步 (L1b),
         * 不在本轮。
         */
        if (ph->p_type == PT_INTERP) {
            char interp[LINUX_PATH_MAX];
            int irc = elf_interp_path(image, size, ph, interp, sizeof interp);

            if (irc != BANIX_OK)
                return irc;                     /* -EINVAL: 越界/无 NUL/超长/空串, 不 panic */

            /* 主程序自己的 AT_PHDR: bias = 第一个 p_offset==0 的 PT_LOAD 的 p_vaddr */
            uint64_t mbias = 0;
            bool mbias_set = false;
            for (uint64_t k = 0; k < phnum && !mbias_set; k++) {
                const struct elf64_phdr *mp =
                    (const struct elf64_phdr *)((const uint8_t *)image + phoff + k * PHDR_SIZE);
                if (mp->p_type == PT_LOAD && mp->p_offset == 0) {
                    mbias = mp->p_vaddr;
                    mbias_set = true;
                }
            }
            out->main_phdr = mbias + phoff + ((eh->e_type == ET_DYN) ? ET_DYN_LOAD_BASE : 0ull);

            int lrc = elf_load_interp(vs, interp, out);
            if (lrc != BANIX_OK)
                return lrc;                     /* ENOENT/ENOEXEC/vspace_mmap 的真码 */

            /*
             * **不要 return** —— 这里 return 的后果是: ld.so 装好了, 但主程序自己的
             * PT_LOAD **一个都没收集/映射**, 而 out->entry 也永远不会被赋值。
             * 于是 exec 层把 AT_PHDR=未映射地址、AT_ENTRY=栈垃圾 交给 ld.so, ld.so
             * 重定位完一跳就 SIGSEGV(139) —— 而且装载日志看起来完全正常 (真机实测就是这个).
             * continue 让同一趟循环继续收集主程序的段, 第二趟统一映射。
             */
            continue;
        }

        /*
         * ---- PT_DYNAMIC: **允许** ----
         *
         * 动态可执行/共享库会同时带 PT_INTERP 与 PT_DYNAMIC。解释 .dynamic 是 ld.so 的
         * 事, 内核在 L1a/L1b 都不需要看它: 段本身不会影响 PT_LOAD 的映射与入口校验
         * (PT_DYNAMIC 不参与映射, 只描述数据在**映像里**的位置)。过去把它与 PT_INTERP
         * 一起拒绝, 是"见到不认识的段就拒"的粗粒度做法; 现在按类型分别处理。
         * 注意: 取 PT_INTERP 路径时用的是**文件偏移**, 与 PT_DYNAMIC 无关。
         */
        if (ph->p_type == PT_DYNAMIC)
            continue;                           /* 交给将来的 ld.so; 内核无需解释 */

        if (ph->p_type != PT_LOAD)
            continue;                      /* PT_NOTE/PT_PHDR/PT_GNU_* 等一律忽略 */

        if (ph->p_memsz == 0)
            continue;                      /* 空段: 没有要映射的东西 */
        if (ph->p_filesz > ph->p_memsz)
            BAD("PT_LOAD p_filesz 0x%lx > p_memsz 0x%lx\n",
                (unsigned long)ph->p_filesz, (unsigned long)ph->p_memsz);
        /*
         * 阶段 4 只支持**页对齐**的段 (真实静态可执行都是)。非对齐段要处理"与
         * 相邻段共享一页"的拷贝, 那既容易写错又会破坏 W^X, 明确拒绝。
         */
        /*
         * ET_DYN (PIE / 动态可执行) 的装载基址。理由: Banix 的用户窗口上界是
         * VSPACE_STACK_TOP = 0x7ffff000, 0x60000000 落在窗口内且离栈/ld.so(0x60000000)
         * 都不冲突 (ld.so 用的就是 0x60000000, 这里给主程序用 0x50000000, 两者相隔 256 MiB)。
         * 静态 ET_EXEC 的 bias 恒为 0, 走下面的老路径。
         */
        const bool     is_dyn = (eh->e_type == ET_DYN);
        const uint64_t bias   = is_dyn ? ET_DYN_LOAD_BASE : 0ull;

        /*
         * 【2026-10-06 修正】对齐规则**两类统一**为 ELF 的不变量:
         *     (p_vaddr - p_offset) % 4096 == 0
         *
         * 原来按类型分流 —— ET_EXEC 走"段必须页对齐"(p_vaddr % 4096 == 0)。
         * 那条规则**只对当时唯一的输入成立**: 能跑的程序(ls / python3)都是
         * ET_DYN(PIE) 且 vaddr ≡ 0。真机撞上 Ubuntu 的**非 PIE `gcc`**:
         *     elf: PT_LOAD p_vaddr 0x4d0e00 is not 4 KiB aligned
         * ⇒ 报 -ENOEXEC, 而 0x4d0e00 (%4096 = 0xe00) **完全合法**。ELF 的规定
         * 从来不是"段必须页对齐", 而是"段地址与文件偏移同余" —— 真实二进制常有
         * "段不在页首"的段, 因为两边**同时** align_down 同一个量, 页内偏移一致,
         * 映射就是对的。下游(segs[].vaddr / .filesz)本来就按这个假设写的:
         *     .vaddr  = seg_va & ~0xFFF
         *     .filesz = p_filesz + (seg_va & 0xFFF)      // 补上页内前导量
         * ⇒ 所以这里放开检查是**与既有映射机制一致的**, 不是新行为。
         */
        if (((ph->p_vaddr - ph->p_offset) & 0xFFFull) != 0) {
            BAD("PT_LOAD breaks the ELF invariant (p_vaddr - p_offset) %% 4096 == 0 "
                "(vaddr=0x%lx off=0x%lx)\n",
                (unsigned long)ph->p_vaddr, (unsigned long)ph->p_offset);
        }

        /* 映射与合法性都按**加上 bias 之后**的地址算 (ET_EXEC 时 bias=0, 与原来等价) */
        const uint64_t seg_va   = bias + ph->p_vaddr;
        /*
         * 文件侧**始终**页对齐: 由上面的不变量可证 `p_offset - delta` 是页对齐的
         * (delta = seg_va & 0xFFF), 即与 `p_offset & ~0xFFF` 等价 ⇒ 不再需要
         * is_dyn 三元。原来 ET_EXEC 走的是 `p_offset` 原值, 那对非页首段是错的
         * (会把段内容整页错位)。
         */
        const uint64_t seg_off  = ph->p_offset & ~(uint64_t)0xFFFull;

        if (!is_user_range(seg_va, ph->p_memsz))
            BAD("PT_LOAD [0x%lx, +0x%lx) outside the legal user range\n",
                (unsigned long)seg_va, (unsigned long)ph->p_memsz);
        if (ph->p_offset > (uint64_t)size ||
            ph->p_filesz > (uint64_t)size - ph->p_offset)
            BAD("PT_LOAD file range out of image (off=0x%lx filesz=0x%lx size=%lu)\n",
                (unsigned long)ph->p_offset, (unsigned long)ph->p_filesz,
                (unsigned long)size);
        if (nsegs >= MAX_LOAD_SEGS)
            BAD("more than %u PT_LOAD segments\n", (unsigned)MAX_LOAD_SEGS);

        uint64_t end = seg_va + ph->p_memsz;        /* is_user_range 已保证不溢出 */
        uint64_t page_end = align_up(end, 4096);

        /* 段之间不得重叠 (按页对齐后的范围比较, 这是真实会打架的粒度)。 */
        for (uint64_t s = 0; s < nsegs; s++) {
            /*
             * 【2026-10-06】左边界必须**页对齐后**再比。seg_va 对非 PIE 二进制
             * 可能不在页首(gcc 的 PT_LOAD p_vaddr=0x4d0e00), 而共享同一页的相邻
             * 两个段是**合法**的(它们只是共用那一页) —— 用未对齐的 seg_va 比会把
             * 它们误判成"重叠"并拒绝装载。
             */
            if ((seg_va & ~(uint64_t)0xFFFull) < segs[s].page_end &&
                segs[s].vaddr < page_end)
                BAD("PT_LOAD segments overlap: [0x%lx,0x%lx) vs [0x%lx,0x%lx)\n",
                    (unsigned long)seg_va, (unsigned long)page_end,
                    (unsigned long)segs[s].vaddr, (unsigned long)segs[s].page_end);
        }

        /*
         * 记录给映射阶段。ET_DYN 的两个对齐调整 (上面 seg_off/seg_skip) 是配套的:
         * 映射从 align_down(va) 起一页一页灌, 文件侧也从 align_down(off) 读, 而
         * seg_va - seg_off = (bias + p_vaddr) - align_down(p_offset) 与页内偏移一致,
         * 所以"页内位置"不需要额外参数 —— vspace_map_range 用 pmm 清零页, 尾部自然为 0。
         */
        /*
         * vaddr 必须**页对齐**再记录: 后面的两趟循环都按 `va += 4096` 走, 而
         * paging_query_page / paging_map_page 都要求页对齐的 va —— 直接把
         * `bias + p_vaddr` (PIE 的段可能不在页首, 例如 0x6cb8) 记进来, 第一趟查询
         * 就返回非 ENOENT ⇒ 整个装载以 -EINVAL 失败 (真机就是这么红的)。
         *
         * 两边**同时** align_down 才能保持页内落点正确 (offset 在 is_dyn 时已 align_down):
         *   (p_vaddr - p_offset) 是页整数倍 ⇒ 两边的页内前导量相同 ⇒ 从 align_down 起
         *   整页拷贝, 字节自然落在正确的页内偏移上; filesz 必须**补上前导量**, 否则会少拷。
         */
        segs[nsegs].vaddr = seg_va & ~(uint64_t)0xFFFull;
        segs[nsegs].end = end;
        segs[nsegs].page_end = page_end;
        segs[nsegs].offset = seg_off;
        segs[nsegs].filesz = ph->p_filesz + (seg_va & 0xFFFull);
        segs[nsegs].pages_mapped = 0;
        segs[nsegs].flags = ph->p_flags;
        nsegs++;

        if (end > brk_max)
            brk_max = end;

        if (ph->p_flags & PF_X) {
            has_exec_seg = true;
            if (eh->e_entry >= ph->p_vaddr && eh->e_entry < end)
                entry_ok = true;
        }
    }

    if (nsegs == 0)
        BAD("no PT_LOAD segment\n");
    if (!has_exec_seg)
        BAD("no executable (PF_X) PT_LOAD segment\n");
    if (!entry_ok)
        BAD("entry 0x%lx is not inside an executable PT_LOAD segment\n",
            (unsigned long)eh->e_entry);

    /* 阶段 4 的弱 W^X: 同段既 W 又 X 只警告 (严格 W^X 留到阶段 7)。 */
    for (uint64_t s = 0; s < nsegs; s++) {
        if ((segs[s].flags & (PF_W | PF_X)) == (PF_W | PF_X))
            KTRACE("elf: warning: PT_LOAD [0x%lx,+0x%lx) is both writable and "
                    "executable (phase 4 allows it; phase 7 will reject)\n",
                    (unsigned long)segs[s].vaddr,
                    (unsigned long)(segs[s].end - segs[s].vaddr));
    }

    /*
     * 目标地址空间必须是"干净"的: 段范围内不允许已有映射。
     * 这样后面的回滚只需处理本次自己映射的页, 绝不会误伤别人。
     */
    for (uint64_t s = 0; s < nsegs; s++) {
        for (uint64_t va = segs[s].vaddr; va < segs[s].page_end; va += 4096) {
            if (paging_query_page(vs->pml4_phys, va, NULL, NULL) != BANIX_ENOENT)
                return BANIX_EINVAL;       /* 调用方给了一个非空地址空间 */
        }
    }

    /* ---- 3) 第二遍: 真正映射 + 拷内容 ---- */
    int rc = BANIX_OK;

    for (uint64_t s = 0; s < nsegs && rc == BANIX_OK; s++) {
        struct load_seg *sg = &segs[s];

        /* 属性: 全部用户可访问; PF_W -> 可写; 非 PF_X -> NX (W^X 的方向)。 */
        uint64_t leaf_flags = PTE_USER;
        if (sg->flags & PF_W)
            leaf_flags |= PTE_WRITE;
        if ((sg->flags & PF_X) == 0)
            leaf_flags |= PTE_NX;

        for (uint64_t va = sg->vaddr; va < sg->page_end; va += 4096) {
            uint64_t pa = pmm_alloc_page();    /* pmm 保证已清零 */
            if (pa == 0) {
                rc = BANIX_ENOMEM;
                break;
            }

            rc = paging_map_page(vs->pml4_phys, va, pa, leaf_flags);
            if (rc != BANIX_OK) {
                pmm_free_page(pa);             /* 还没进页表, 直接归还 */
                break;
            }

            /*
             * 拷文件内容 + 零填 BSS。走 HHDM 别名写: 不切 CR3, 也不依赖目标地址
             * 空间是当前地址空间 (exec 正是"先装好再切")。
             */
            uint8_t *dst = (uint8_t *)(uintptr_t)paging_phys_to_virt(pa);
            uint64_t seg_off = va - sg->vaddr;
            uint64_t copy = 0;

            if (seg_off < sg->filesz) {
                copy = sg->filesz - seg_off;
                if (copy > 4096)
                    copy = 4096;
            }
            memset(dst, 0, 4096);              /* p_memsz - p_filesz 部分显式清零 */
            if (copy != 0)
                memcpy(dst, (const uint8_t *)image + sg->offset + seg_off, (size_t)copy);

            sg->pages_mapped++;
        }
    }

    if (rc != BANIX_OK) {
        /*
         * 回滚: 只撤销**本次**映射的页 (每段已成功的页数前缀), 顺序是
         * "先 unmap 再归还 PMM"。中间层页表页留给 vspace_destroy() 统一回收。
         */
        for (uint64_t s = 0; s < nsegs; s++) {
            struct load_seg *sg = &segs[s];
            for (uint64_t k = 0; k < sg->pages_mapped; k++) {
                uint64_t va = sg->vaddr + k * 4096;
                uint64_t pa = 0;

                if (paging_query_page(vs->pml4_phys, va, &pa, NULL) != BANIX_OK) {
                    KTRACE("elf: rollback: 0x%lx unexpectedly unmapped\n",
                            (unsigned long)va);
                    continue;
                }
                paging_unmap_page(vs->pml4_phys, va);
                if (pa != 0)
                    pmm_free_page(pa);
            }
            sg->pages_mapped = 0;
        }
        KTRACE("elf: load failed (%d); rolled back all pages mapped by this call\n", rc);
        return rc;
    }

    /*
     * ET_DYN 的入口必须加装载基址: 段是按 `bias + p_vaddr` 映射的, 而 e_entry 是
     * **未加基址**的镜像内偏移 (例如 0x1960)。少加 bias 的症状是"装载成功但跳到未映射
     * 内存" —— 比装载失败更难查, 所以这里必须加。ET_EXEC 的 bias 恒为 0。
     */
    out->entry = eh->e_entry + ((eh->e_type == ET_DYN) ? ET_DYN_LOAD_BASE : 0ull);
    /*
     * 决定性诊断 (常开, 一行): `entry` 是要经 AT_ENTRY 交给 ld.so 的**最终**入口 ——
     * ld.so 重定位完会跳到这里, 所以它必须落在主程序被映射的区间里。把 raw 与最终值
     * 一起打出来, 可以一次分清"e_entry 读错了"与"下游打印/传递错了"这两种完全不同的病。
     */
    /*
     * 【顺序修正 2026-10-06】下面两行**必须先于**那行打印。
     * 原顺序是先打印后赋值 ⇒ 打出来的是结构体里**未初始化的垃圾**(真机四次四个不同值:
     * 0xffffffff800174d5 / 0xf0000000e / 0x2500000024f / 0x2c6000002c5), 看着像故障、
     * 其实对功能无影响 —— 但"诊断行打垃圾"比没有诊断更坏: 它会把排查引到错误方向。
     */
    out->brk_start = align_up(brk_max, BRK_ALIGN);
    out->brk_end   = out->brk_start;

    KTRACE("elf: entry raw=0x%lx type=%u -> out->entry=0x%lx brk=0x%lx\n",
            (unsigned long)eh->e_entry, (unsigned)eh->e_type,
            (unsigned long)out->entry, (unsigned long)out->brk_start);

    KTRACE("elf: loaded entry=0x%lx segments=%lu brk=0x%lx\n",
            (unsigned long)out->entry, (unsigned long)nsegs,
            (unsigned long)out->brk_start);
    return BANIX_OK;
}
